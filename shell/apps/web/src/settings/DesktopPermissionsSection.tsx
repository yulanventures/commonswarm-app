import { FolderIcon, MicIcon, MonitorIcon, ShieldIcon } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  Button,
  Select,
  SelectItem,
  SelectPopup,
  SelectTrigger,
  SelectValue,
  SettingsGroup,
} from "../kit/index.ts";
import type { DesktopIpcResult } from "../desktop-bridge.ts";

export type DesktopPermissionKind = "microphone" | "screen" | "folders";

export interface DesktopPermissionEntryView {
  readonly kind: DesktopPermissionKind;
  readonly label: string;
  readonly status: string;
  readonly canRequest: boolean;
  readonly canOpenSettings: boolean;
}

export interface DesktopPermissionsSnapshotView {
  readonly platform: string;
  readonly macOsSupported: boolean;
  readonly permissions: Readonly<Record<DesktopPermissionKind, DesktopPermissionEntryView>>;
}

export type LinuxSecretStoreOption = "auto" | "gnome-libsecret" | "kwallet" | "kwallet5" | "kwallet6";

export interface DesktopPermissionsBridgePort {
  getPermissionsStatus(): Promise<DesktopIpcResult<DesktopPermissionsSnapshotView>>;
  requestPermission(input: {
    kind: DesktopPermissionKind;
  }): Promise<DesktopIpcResult<{ readonly granted: boolean; readonly snapshot: DesktopPermissionsSnapshotView }>>;
  openPermissionSettings(input: {
    kind: DesktopPermissionKind;
  }): Promise<DesktopIpcResult<{ readonly opened: boolean; readonly url: string | null }>>;
  getPrefs?: () => Promise<DesktopIpcResult<{ readonly linuxPasswordStore?: LinuxSecretStoreOption }>>;
  setPrefs?: (patch: {
    readonly linuxPasswordStore: LinuxSecretStoreOption;
  }) => Promise<DesktopIpcResult<{ readonly linuxPasswordStore?: LinuxSecretStoreOption }>>;
}

const LINUX_STORE_OPTIONS: readonly { readonly value: LinuxSecretStoreOption; readonly label: string }[] = [
  { value: "auto", label: "Automatic (OS Secret Service)" },
  { value: "gnome-libsecret", label: "GNOME Keyring / libsecret" },
  { value: "kwallet6", label: "KWallet 6" },
  { value: "kwallet5", label: "KWallet 5" },
  { value: "kwallet", label: "KWallet" },
];

export function detectDesktopPermissionsBridge(
  win: unknown = typeof window !== "undefined" ? window : undefined,
): DesktopPermissionsBridgePort | null {
  if (!win || typeof win !== "object") return null;
  const candidate = (win as { commonswarmDesktop?: Partial<DesktopPermissionsBridgePort> }).commonswarmDesktop;
  if (
    !candidate ||
    typeof candidate.getPermissionsStatus !== "function" ||
    typeof candidate.requestPermission !== "function" ||
    typeof candidate.openPermissionSettings !== "function"
  ) {
    return null;
  }
  return candidate as DesktopPermissionsBridgePort;
}

function PermissionIcon({ kind }: { readonly kind: DesktopPermissionKind }) {
  if (kind === "microphone") return <MicIcon className="size-4 text-ink-muted" aria-hidden="true" />;
  if (kind === "screen") return <MonitorIcon className="size-4 text-ink-muted" aria-hidden="true" />;
  return <FolderIcon className="size-4 text-ink-muted" aria-hidden="true" />;
}

/**
 * macOS permissions (microphone, screen recording, files & folders ONLY) and Linux safe
 * secret-storage backend preference section inside Desktop Settings.
 */
export function DesktopPermissionsSection({
  bridgeOverride,
}: {
  readonly bridgeOverride?: DesktopPermissionsBridgePort | null;
}) {
  const bridge = bridgeOverride !== undefined ? bridgeOverride : detectDesktopPermissionsBridge();
  const [snapshot, setSnapshot] = useState<DesktopPermissionsSnapshotView | null>(null);
  const [linuxStore, setLinuxStore] = useState<LinuxSecretStoreOption>("auto");
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    if (!bridge) return;
    const res = await bridge.getPermissionsStatus();
    if (res.ok) {
      setSnapshot(res.data);
    }
    if (bridge.getPrefs) {
      const prefs = await bridge.getPrefs();
      if (prefs.ok && prefs.data.linuxPasswordStore) {
        setLinuxStore(prefs.data.linuxPasswordStore);
      }
    }
  }, [bridge]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  if (!bridge || !snapshot) return null;
  if (!snapshot.macOsSupported && snapshot.platform !== "linux") return null;

  const entries: readonly DesktopPermissionEntryView[] = [
    snapshot.permissions.microphone,
    snapshot.permissions.screen,
    snapshot.permissions.folders,
  ];

  return (
    <section data-slot="desktop-permissions-section" className="flex flex-col gap-3">
      {snapshot.macOsSupported ? (
        <div className="flex flex-col gap-2">
          <h3 className="text-sm font-medium">Permissions</h3>
          <ul className="flex flex-col gap-2">
            {entries.map((entry) => (
              <li key={entry.kind} data-slot={`permission-row-${entry.kind}`} className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <PermissionIcon kind={entry.kind} />
                  <span className="text-sm">{entry.label}</span>
                  <span className="text-xs text-muted-foreground">{entry.status}</span>
                </div>
                <div className="flex items-center gap-1.5">
                  {entry.canRequest ? (
                    <Button
                      type="button"
                      size="xs"
                      tone="secondary"
                      disabled={busy}
                      onClick={async () => {
                        setBusy(true);
                        try {
                          const res = await bridge.requestPermission({ kind: entry.kind });
                          if (res.ok) setSnapshot(res.data.snapshot);
                        } finally {
                          setBusy(false);
                        }
                      }}
                    >
                      Allow
                    </Button>
                  ) : null}
                  {entry.canOpenSettings ? (
                    <Button
                      type="button"
                      size="xs"
                      tone="ghost"
                      disabled={busy}
                      onClick={() => void bridge.openPermissionSettings({ kind: entry.kind })}
                    >
                      System Settings
                    </Button>
                  ) : null}
                </div>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {snapshot.platform === "linux" && bridge.setPrefs ? (
        <div data-slot="linux-secret-storage-section" className="flex flex-col gap-2">
          <div className="flex items-center gap-2">
            <ShieldIcon className="size-4 text-ink-muted" aria-hidden="true" />
            <h3 className="text-sm font-medium">Secret Storage Backend</h3>
          </div>
          <SettingsGroup>
            <div data-slot="settings-row" className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
              <span className="text-sm font-medium text-foreground">Keyring backend</span>
              <Select
                value={linuxStore}
                disabled={busy}
                onValueChange={async (value) => {
                  if (typeof value !== "string") return;
                  const next = value as LinuxSecretStoreOption;
                  setLinuxStore(next);
                  setBusy(true);
                  try {
                    await bridge.setPrefs?.({ linuxPasswordStore: next });
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                <SelectTrigger size="sm" aria-label="Linux secret storage backend" className="w-64">
                  <SelectValue>
                    {LINUX_STORE_OPTIONS.find((opt) => opt.value === linuxStore)?.label ?? linuxStore}
                  </SelectValue>
                </SelectTrigger>
                <SelectPopup>
                  {LINUX_STORE_OPTIONS.map((opt) => (
                    <SelectItem key={opt.value} value={opt.value}>
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectPopup>
              </Select>
            </div>
          </SettingsGroup>
        </div>
      ) : null}
    </section>
  );
}
