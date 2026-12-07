/**
 * Native Electron application menu builder for CommonSwarm Desktop.
 *
 * Keeps standard macOS/desktop Edit/View/Window behaviors intact while wiring
 * `CommonSwarm -> Check for Updates…` (macOS) and `Help -> Check for Updates…`
 * (Linux/Windows) to the exact same renderer update-check flow.
 */

export interface DesktopMenuItemTemplate {
  readonly label?: string;
  readonly role?: string;
  readonly type?: "normal" | "separator" | "submenu" | "checkbox" | "radio";
  readonly submenu?: readonly DesktopMenuItemTemplate[];
  readonly click?: () => void;
}

export interface ElectronMenuLike {
  buildFromTemplate(template: readonly DesktopMenuItemTemplate[]): unknown;
  setApplicationMenu(menu: unknown): void;
}

export interface BuildDesktopMenuOptions {
  readonly appName?: string;
  readonly platform?: NodeJS.Platform;
  readonly onCheckForUpdates: () => void;
  readonly onConfigureHostRuntimeLimit?: () => void;
  readonly onCopyDebugLog?: () => void;
}

export function resolveDesktopMenuAppName(appName?: string | null): string {
  const trimmed = typeof appName === "string" ? appName.trim() : "";
  if (!trimmed || trimmed === "Electron" || trimmed === "@commonswarm/shell-desktop") {
    return "CommonSwarm";
  }
  return trimmed;
}

export function buildDesktopApplicationMenuTemplate(
  options: BuildDesktopMenuOptions,
): readonly DesktopMenuItemTemplate[] {
  const appName = resolveDesktopMenuAppName(options.appName);
  const platform = options.platform ?? process.platform;
  const checkUpdatesItem: DesktopMenuItemTemplate = {
    label: "Check for Updates…",
    click: () => options.onCheckForUpdates(),
  };

  const hostSettings = options.onConfigureHostRuntimeLimit
    ? [{ label: "Local Host Runtime Limit…", click: options.onConfigureHostRuntimeLimit }]
    : [];
  const copyDebugLogItems: DesktopMenuItemTemplate[] = options.onCopyDebugLog
    ? [{ label: "Copy Debug Log", click: () => options.onCopyDebugLog?.() }]
    : [];
  if (platform === "darwin") {
    return [
      {
        label: appName,
        submenu: [
          { role: "about", label: `About ${appName}` },
          checkUpdatesItem,
          ...hostSettings,
          { type: "separator" },
          { role: "services" },
          { type: "separator" },
          { role: "hide", label: `Hide ${appName}` },
          { role: "hideOthers" },
          { role: "unhide" },
          { type: "separator" },
          { role: "quit", label: `Quit ${appName}` },
        ],
      },
      {
        label: "Edit",
        submenu: [
          { role: "undo" },
          { role: "redo" },
          { type: "separator" },
          { role: "cut" },
          { role: "copy" },
          { role: "paste" },
          { role: "pasteAndMatchStyle" },
          { role: "delete" },
          { role: "selectAll" },
        ],
      },
      {
        label: "View",
        submenu: [
          { role: "reload" },
          { role: "forceReload" },
          { type: "separator" },
          { role: "resetZoom" },
          { role: "zoomIn" },
          { role: "zoomOut" },
          { type: "separator" },
          { role: "togglefullscreen" },
        ],
      },
      {
        label: "Window",
        submenu: [
          { role: "minimize" },
          { role: "zoom" },
          { type: "separator" },
          { role: "front" },
          { role: "close" },
        ],
      },
      ...(copyDebugLogItems.length > 0
        ? [
            {
              label: "Help",
              role: "help",
              submenu: copyDebugLogItems,
            },
          ]
        : []),
    ];
  }

  return [
    {
      label: "File",
      submenu: [...hostSettings, { role: "quit" }],
    },
    {
      label: "Edit",
      submenu: [
        { role: "undo" },
        { role: "redo" },
        { type: "separator" },
        { role: "cut" },
        { role: "copy" },
        { role: "paste" },
        { role: "delete" },
        { role: "selectAll" },
      ],
    },
    {
      label: "View",
      submenu: [
        { role: "reload" },
        { role: "forceReload" },
        { type: "separator" },
        { role: "resetZoom" },
        { role: "zoomIn" },
        { role: "zoomOut" },
        { role: "separator" },
        { role: "togglefullscreen" },
      ],
    },
    {
      label: "Window",
      submenu: [{ role: "minimize" }, { role: "close" }],
    },
    {
      label: "Help",
      submenu: [checkUpdatesItem, ...copyDebugLogItems],
    },
  ];
}

export function installDesktopApplicationMenu(
  menuApi: ElectronMenuLike | null | undefined,
  options: BuildDesktopMenuOptions,
): boolean {
  if (
    !menuApi ||
    typeof menuApi.buildFromTemplate !== "function" ||
    typeof menuApi.setApplicationMenu !== "function"
  ) {
    return false;
  }
  const template = buildDesktopApplicationMenuTemplate(options);
  const built = menuApi.buildFromTemplate(template);
  menuApi.setApplicationMenu(built);
  return true;
}
