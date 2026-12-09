import { desktopBranding } from "../app/DesktopAppIdentity.ts";

export interface DesktopMenuItemTemplate {
  readonly label?: string;
  readonly role?: string;
  readonly type?: "separator";
  readonly submenu?: readonly DesktopMenuItemTemplate[];
  readonly click?: () => void;
}

export interface ElectronMenuLike {
  buildFromTemplate(template: readonly DesktopMenuItemTemplate[]): unknown;
  setApplicationMenu(menu: unknown): void;
}

export function buildDesktopApplicationMenuTemplate(options: {
  platform: NodeJS.Platform;
  onCheckForUpdates: () => void;
  onConfigureHostRuntimeLimit?: () => void;
  onCopyDebugLog?: () => void;
}): readonly DesktopMenuItemTemplate[] {
  const check = { label: "Check for Updates…", click: options.onCheckForUpdates };
  const host = options.onConfigureHostRuntimeLimit
    ? [{ label: "Local Host Runtime Limit…", click: options.onConfigureHostRuntimeLimit }]
    : [];
  const debug = options.onCopyDebugLog
    ? [{ label: "Copy Debug Log", click: options.onCopyDebugLog }]
    : [];
  const mac = options.platform === "darwin";
  return [
    mac ? {
      label: desktopBranding.baseName,
      submenu: [
        { role: "about" },
        check,
        ...host,
        { type: "separator" },
        { role: "services" },
        { type: "separator" },
        { role: "hide" },
        { role: "hideOthers" },
        { role: "unhide" },
        { type: "separator" },
        { role: "quit" },
      ],
    } : { label: "File", submenu: [...host, { role: "quit" }] },
    { role: "editMenu" },
    { role: "viewMenu" },
    { role: "windowMenu" },
    { role: "help", submenu: [...(mac ? [] : [check]), ...debug] },
  ];
}

export function installDesktopApplicationMenu(
  menu: ElectronMenuLike | undefined,
  options: Parameters<typeof buildDesktopApplicationMenuTemplate>[0],
): void {
  if (!menu) return;
  menu.setApplicationMenu(menu.buildFromTemplate(buildDesktopApplicationMenuTemplate(options)));
}
