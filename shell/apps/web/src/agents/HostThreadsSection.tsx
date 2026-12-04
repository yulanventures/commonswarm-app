import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import type {
  HostDeviceDescriptor,
  HostDeviceShellStore,
  HostDeviceShellStoreState,
} from "../../../../packages/session-client/src/index.ts";
import { LaunchHostThreadDialog } from "../agent-dm/LaunchHostThreadDialog.tsx";
import { formatHostThreadKindBadge, sanitizeDisplayText } from "../agent-dm/model.ts";
import { Button } from "../kit/index.ts";

const NOOP_SUBSCRIBE = () => () => {};
const GET_NULL_SHELL_STATE = (): HostDeviceShellStoreState | null => null;

export interface HostThreadsSectionProps {
  readonly device: HostDeviceDescriptor;
  readonly online: boolean;
  readonly getStore: (deviceId: string) => HostDeviceShellStore | null;
  readonly acquireStore: (deviceId: string) => HostDeviceShellStore | null;
  readonly releaseStore: (deviceId: string) => void;
  readonly onOpenThread?: ((deviceId: string, threadId: string) => void) | null;
}

export function HostThreadsSection({
  device,
  online,
  getStore,
  acquireStore,
  releaseStore,
  onOpenThread = null,
}: HostThreadsSectionProps) {
  const [expanded, setExpanded] = useState(false);
  const [store, setStore] = useState<HostDeviceShellStore | null>(() => getStore(device.deviceId));
  const [launchOpen, setLaunchOpen] = useState(false);
  const mountedRef = useRef(true);
  const deviceIdRef = useRef(device.deviceId);
  deviceIdRef.current = device.deviceId;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    setStore(getStore(device.deviceId));
  }, [device.deviceId, getStore]);

  useEffect(() => {
    if (!expanded && !launchOpen) return;
    const acquired = acquireStore(device.deviceId);
    setStore(acquired);
    if (acquired && online && acquired.getRelayClient().getState() === "idle") {
      void acquired.connect().catch(() => {});
    }
    return () => {
      releaseStore(device.deviceId);
    };
  }, [expanded, launchOpen, device.deviceId, online, acquireStore, releaseStore]);

  const shellState = useSyncExternalStore(
    store ? store.subscribe : NOOP_SUBSCRIBE,
    store ? store.getSnapshot : GET_NULL_SHELL_STATE,
  );

  const threads = shellState?.threads ?? [];
  const projectsById = new Map((shellState?.projects ?? []).map((p) => [p.projectId, p.title]));
  const canLaunch = Boolean(store && shellState?.hostOnline && (shellState?.projects.length ?? 0) > 0);

  return (
    <div data-slot="host-schedules" data-host-threads={device.deviceId}>
      <div data-slot="host-schedules-head">
        <button
          type="button"
          data-slot="host-schedules-toggle"
          aria-expanded={expanded}
          onClick={() => setExpanded((prev) => !prev)}
        >
          <span>{expanded ? "▾" : "▸"}</span>
          <span>Threads</span>
          {threads.length > 0 ? <span data-slot="host-schedules-count">{threads.length}</span> : null}
        </button>

        {expanded ? (
          <div data-slot="host-schedules-actions">
            <Button
              tone="quiet"
              size="xs"
              type="button"
              disabled={!canLaunch}
              data-host-thread-new={device.deviceId}
              onClick={() => setLaunchOpen(true)}
            >
              New
            </Button>
          </div>
        ) : null}
      </div>

      {expanded ? (
        <div data-slot="host-schedules-body">
          {threads.length === 0 ? (
            <p data-slot="host-schedules-empty">
              {online ? (shellState?.hostOnline ? "No active threads" : "Connecting…") : "Host offline"}
            </p>
          ) : (
            <ul data-slot="host-schedule-rows">
              {threads.map((thread) => {
                const badge = thread.branch ?? formatHostThreadKindBadge(thread.kind);
                const projectName = projectsById.get(thread.projectId);
                return (
                  <li key={thread.threadId} data-slot="host-schedule-row" data-host-thread-id={thread.threadId}>
                    <div data-slot="host-schedule-main">
                      <span
                        data-slot="agent-thread-switcher-dot"
                        data-run-state={thread.runState}
                        aria-hidden="true"
                      />
                      <span data-slot="host-schedule-title">
                        {sanitizeDisplayText(thread.title)}
                      </span>
                      {projectName ? (
                        <span data-slot="host-schedule-meta">{sanitizeDisplayText(projectName)}</span>
                      ) : null}
                      {badge ? (
                        <span data-slot="host-schedule-cadence">{sanitizeDisplayText(badge)}</span>
                      ) : null}
                      {thread.pinned ? (
                        <span data-slot="host-schedule-status">Pinned</span>
                      ) : null}
                      {thread.settled ? (
                        <span data-slot="host-schedule-status">Settled</span>
                      ) : null}
                    </div>
                    {onOpenThread ? (
                      <div data-slot="host-schedule-controls">
                        <Button
                          tone="quiet"
                          size="xs"
                          type="button"
                          data-open-host-thread={thread.threadId}
                          onClick={() => onOpenThread(device.deviceId, thread.threadId)}
                        >
                          Open
                        </Button>
                      </div>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      ) : null}

      {store ? (
        <LaunchHostThreadDialog
          open={launchOpen}
          onOpenChange={setLaunchOpen}
          hostShellStore={store}
          hostShellState={shellState}
          device={device}
          onLaunched={(threadId) => {
            if (mountedRef.current && deviceIdRef.current === device.deviceId) {
              onOpenThread?.(device.deviceId, threadId);
            }
          }}
        />
      ) : null}
    </div>
  );
}
