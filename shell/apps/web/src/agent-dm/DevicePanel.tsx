import { CameraIcon, PlayIcon, RefreshCwIcon, SmartphoneIcon, SquareIcon } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Button, fitDeviceFrame } from "../kit/index.ts";
import type { DesktopAuthoritativeClaim, DesktopIpcResult } from "../desktop-bridge.ts";

export interface SimulatorDeviceItem {
  readonly deviceId: string;
  readonly platform: "ios" | "android";
  readonly name: string;
  readonly state: "booted" | "shutdown" | "unavailable";
  readonly runtime: string | null;
}

export interface AttachedDeviceItem {
  readonly sessionId: string;
  readonly threadId: string;
  readonly deviceId: string;
  readonly platform: "ios" | "android";
  readonly name: string;
  readonly attachedAtMs: number;
}

export interface DesktopDeviceBridgePort {
  deviceList(input: {
    context: DesktopAuthoritativeClaim;
    threadId?: string;
  }): Promise<
    DesktopIpcResult<{
      readonly devices: readonly SimulatorDeviceItem[];
      readonly sessions: readonly AttachedDeviceItem[];
    }>
  >;
  deviceOpen(input: {
    context: DesktopAuthoritativeClaim;
    threadId: string;
    deviceId: string;
    platform: "ios" | "android";
    name?: string;
    userInitiated: true;
  }): Promise<DesktopIpcResult<{ readonly session: AttachedDeviceItem }>>;
  deviceScreenshot(input: {
    context: DesktopAuthoritativeClaim;
    threadId: string;
    deviceId: string;
    platform: "ios" | "android";
    userInitiated: true;
  }): Promise<DesktopIpcResult<{ readonly mimeType: "image/png"; readonly dataUrl: string; readonly byteLength: number }>>;
  deviceClose(input: {
    context: DesktopAuthoritativeClaim;
    threadId: string;
    sessionId?: string;
    deviceId?: string;
    platform?: "ios" | "android";
    shutdown?: boolean;
    userInitiated?: boolean;
  }): Promise<DesktopIpcResult<{ readonly closed: boolean; readonly shutdownExecuted: boolean }>>;
  deviceCloseThread(input: {
    context: DesktopAuthoritativeClaim;
    threadId: string;
  }): Promise<DesktopIpcResult<{ readonly closedCount: number }>>;
}

export interface DevicePanelProps {
  readonly threadId: string;
  readonly context: DesktopAuthoritativeClaim;
  readonly bridge: DesktopDeviceBridgePort;
}

export function computeDevicePreviewDimensions(viewportWidth: number, viewportHeight: number) {
  return fitDeviceFrame(9 / 19.5, viewportWidth, viewportHeight, 16);
}

/**
 * Local iOS Simulator / Android Emulator panel surface for CommonSwarm Desktop.
 * Every device action passes `userInitiated: true` and strict authoritative context to main IPC.
 */
export function DevicePanel({ threadId, context, bridge }: DevicePanelProps) {
  const [devices, setDevices] = useState<readonly SimulatorDeviceItem[]>([]);
  const [sessions, setSessions] = useState<readonly AttachedDeviceItem[]>([]);
  const [screenshotUrl, setScreenshotUrl] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const bridgeRef = useRef(bridge);
  bridgeRef.current = bridge;
  const contextRef = useRef(context);
  contextRef.current = context;

  const refresh = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await bridgeRef.current.deviceList({ context: contextRef.current, threadId });
      if (!res.ok) {
        setError(res.error.message);
        return;
      }
      setDevices(res.data.devices);
      setSessions(res.data.sessions);
    } finally {
      setBusy(false);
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
      void bridgeRef.current.deviceCloseThread({ context: scopeContext, threadId }).catch(() => {});
    };
  }, [threadId, context.loginId, context.workspaceId, context.viewGeneration, refresh]);

  const handleOpen = async (device: SimulatorDeviceItem) => {
    setBusy(true);
    setError(null);
    try {
      const res = await bridge.deviceOpen({
        context,
        threadId,
        deviceId: device.deviceId,
        platform: device.platform,
        name: device.name,
        userInitiated: true,
      });
      if (!res.ok) {
        setError(res.error.message);
        return;
      }
      setSessions((prev) => [...prev, res.data.session]);
    } finally {
      setBusy(false);
    }
  };

  const handleScreenshot = async (session: AttachedDeviceItem) => {
    setBusy(true);
    setError(null);
    try {
      const res = await bridge.deviceScreenshot({
        context,
        threadId,
        deviceId: session.deviceId,
        platform: session.platform,
        userInitiated: true,
      });
      if (!res.ok) {
        setError(res.error.message);
        return;
      }
      setScreenshotUrl(res.data.dataUrl);
    } finally {
      setBusy(false);
    }
  };

  const handleClose = async (session: AttachedDeviceItem, shutdown: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const res = await bridge.deviceClose({
        context,
        threadId,
        sessionId: session.sessionId,
        deviceId: session.deviceId,
        platform: session.platform,
        shutdown,
        userInitiated: true,
      });
      if (!res.ok) {
        setError(res.error.message);
        return;
      }
      setSessions((prev) => prev.filter((s) => s.sessionId !== session.sessionId));
      setScreenshotUrl(null);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section data-slot="desktop-device-panel" className="flex flex-col gap-2">
      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1 text-xs font-medium">
          <SmartphoneIcon className="size-3.5" />
          <span>Devices</span>
        </span>
        <Button type="button" size="xs" iconOnly tone="ghost" aria-label="Refresh devices" onClick={() => void refresh()} disabled={busy}>
          <RefreshCwIcon className="size-3.5" />
        </Button>
      </div>
      {error ? (
        <div data-slot="desktop-device-error" role="alert" className="text-xs text-destructive">
          {error}
        </div>
      ) : null}
      {sessions.length > 0 ? (
        <div data-slot="desktop-device-sessions" className="flex flex-col gap-1.5">
          {sessions.map((session) => (
            <div key={session.sessionId} className="flex items-center justify-between gap-1 text-xs">
              <span>{session.name}</span>
              <div className="inline-flex items-center gap-1">
                {session.platform === "ios" ? (
                  <Button
                    type="button"
                    size="xs"
                    iconOnly
                    tone="ghost"
                    aria-label={`Screenshot ${session.name}`}
                    onClick={() => void handleScreenshot(session)}
                    disabled={busy}
                  >
                    <CameraIcon className="size-3.5" />
                  </Button>
                ) : null}
                <Button
                  type="button"
                  size="xs"
                  iconOnly
                  tone="ghost"
                  aria-label={`Stop ${session.name}`}
                  onClick={() => void handleClose(session, true)}
                  disabled={busy}
                >
                  <SquareIcon className="size-3.5" />
                </Button>
              </div>
            </div>
          ))}
        </div>
      ) : null}
      {screenshotUrl ? (
        <img
          src={screenshotUrl}
          alt="Device simulator screenshot"
          data-slot="desktop-device-screenshot"
          className="max-h-72 w-auto rounded border border-border object-contain"
        />
      ) : null}
      {devices.length > 0 ? (
        <ul data-slot="desktop-device-list" className="flex flex-col gap-1">
          {devices.map((device) => (
            <li key={`${device.platform}:${device.deviceId}`} className="flex items-center justify-between gap-2 text-xs">
              <span>{device.name}</span>
              <Button
                type="button"
                size="xs"
                tone="secondary"
                onClick={() => void handleOpen(device)}
                disabled={busy}
              >
                <PlayIcon className="size-3" />
                <span>Open</span>
              </Button>
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}
