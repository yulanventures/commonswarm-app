import { useEffect, useLayoutEffect, useState, useSyncExternalStore, type ComponentProps } from "react";
import { Link, useLocation, useNavigate } from "@tanstack/react-router";
import { EnvironmentId, ThreadId } from "@stock/contracts";
import { CompanyLayout, useCompanyScopeKey, useLocalSeatThreads, useStockRemoteDirectory, type LocalSeatThread } from "#company";
import { AppSidebarLayout as StockLayout } from "~upstream/components/AppSidebarLayout";
import { SidebarUpdatePill } from "~/components/sidebar/SidebarUpdatePill";
import { appAtomRegistry } from "~/rpc/atomRegistry";
import { environmentThreadShells } from "~/state/threads";
import {
  readStockEnvironment, releaseStockSeat, selectStockSeat, subscribeStockEnvironment,
} from "../lib/stock-ipc";
import { sections } from "../../company-routes/_chat.company";
import { setStockDraftScope } from "../lib/stock-drafts";
import { observeRemoteStock, remoteStockEnvironments } from "../lib/stock-remote";
import styles from "../../company/surfaces.css?url";

function useBoundThreads(environmentId: string | undefined) {
  const atom = environmentId ? environmentThreadShells.environmentThreadsAtom(EnvironmentId.make(environmentId)) : null;
  return useSyncExternalStore(
    (notify) => atom ? appAtomRegistry.subscribe(atom, notify) : () => {},
    () => atom ? appAtomRegistry.get(atom) : undefined,
  );
}

function DesktopUpdateControl() {
  return <ul className="flex items-center"><SidebarUpdatePill /></ul>;
}

function CompanyRail({ showSidebar }: { showSidebar?: boolean }) {
  const seats = useLocalSeatThreads();
  const navigate = useNavigate();
  const environmentId = useSyncExternalStore(subscribeStockEnvironment, readStockEnvironment);
  const threads = useBoundThreads(environmentId);
  const [selection, setSelection] = useState<LocalSeatThread>();
  const [failed, setFailed] = useState(false);
  const remote = useSyncExternalStore(observeRemoteStock, remoteStockEnvironments);
  const pathname = useLocation({ select: location => location.pathname });
  const remoteSelected = remote.find(host => host.id === pathname.split("/")[1]);
  useStockRemoteDirectory();
  useEffect(() => () => releaseStockSeat(), []);
  useEffect(() => {
    if (!selection || !environmentId) return;
    void navigate({
      to: "/$environmentId/$threadId",
      params: { environmentId: EnvironmentId.make(environmentId), threadId: ThreadId.make(selection.threadId) },
    });
  }, [environmentId, navigate, selection]);
  useEffect(() => {
    if (!selection || seats.some((seat) => seat.seatId === selection.seatId && seat.threadId === selection.threadId)) return;
    setSelection(undefined);
    releaseStockSeat();
  }, [seats, selection]);
  const select = (seat: LocalSeatThread | undefined) => {
    setSelection(seat);
    setFailed(false);
    releaseStockSeat();
    if (seat) void selectStockSeat(seat.seatId, seat.threadId).then((ok) => setFailed(!ok));
  };
  return (
    <>
      <link rel="stylesheet" href={styles} />
      <nav aria-label="Company" className="flex flex-wrap items-center gap-3 px-4 pb-2">
        {sections.map(([surface, label]) => (
          <Link key={surface} to={`/company/${surface}`} activeProps={{ className: "font-semibold underline" }}>
            {label}
          </Link>
        ))}
        <Link to="/settings/workspace">Settings</Link>
        <Link to="/usage">Usage</Link>
        {seats.length > 0 && (
          <select aria-label="Local seat" value={selection?.seatId ?? ""} onChange={(event) =>
            select(seats.find((seat) => seat.seatId === event.target.value))
          }>
            <option value="">Local threads</option>
            {seats.map((seat) => (
              <option key={seat.seatId} value={seat.seatId}>
                {threads?.find((thread) => thread.id === seat.threadId)?.title ?? seat.label}
              </option>
            ))}
          </select>
        )}
        {remote.length > 0 && (
          <select aria-label="Remote host" value={remoteSelected?.id ?? ""} onChange={event => {
            const host = remote.find(row => row.id === event.target.value);
            if (!host) return;
            setSelection(undefined);
            setFailed(false);
            releaseStockSeat();
            void navigate({
              to: "/$environmentId/$threadId",
              params: { environmentId: EnvironmentId.make(host.id), threadId: ThreadId.make(host.threadId) },
            });
          }}>
            <option value="">Remote hosts</option>
            {remote.map(host => <option key={host.id} value={host.id}>{host.label}</option>)}
          </select>
        )}
        {remoteSelected?.presence === "connecting" && <span role="status">Connecting</span>}
        {remoteSelected?.presence === "offline" && <span role="status">Offline</span>}
        {failed && <span role="status">Local thread unavailable</span>}
        {(showSidebar === false || (!environmentId && remote.length === 0)) && <DesktopUpdateControl />}
      </nav>
    </>
  );
}

function DesktopThreadLayout(props: ComponentProps<typeof StockLayout>) {
  const environmentId = useSyncExternalStore(subscribeStockEnvironment, readStockEnvironment);
  const remote = useSyncExternalStore(observeRemoteStock, remoteStockEnvironments);
  const pathname = useLocation({ select: (location) => location.pathname });
  const navigate = useNavigate();
  const [, routeEnvironment, routeThread] = pathname.split("/");
  const remoteMatch = remote.find(host => host.id === routeEnvironment && host.threadId === routeThread);
  const matchingThread = routeEnvironment === environmentId || Boolean(remoteMatch);
  const showPage = pathname.startsWith("/company/") || pathname === "/settings" ||
    pathname.startsWith("/settings/") || pathname === "/usage" || matchingThread;
  const draftScope = useCompanyScopeKey(remoteMatch?.id ?? environmentId);
  useLayoutEffect(() => {
    setStockDraftScope(draftScope);
    return () => setStockDraftScope(undefined);
  }, [draftScope, remoteMatch?.marker]);
  useEffect(() => {
    if (!showPage) void navigate({ to: "/company/channels", replace: true });
  }, [navigate, showPage]);
  return (
    <div className="company-stock-body relative min-h-0 flex-1 overflow-hidden">
      <StockLayout showSidebar={props.showSidebar !== false && Boolean(environmentId || remote.length)}>
        {showPage && (!remoteMatch || remoteMatch.presence === "connected") ? props.children : null}
      </StockLayout>
    </div>
  );
}

export function AppSidebarLayout(props: ComponentProps<typeof StockLayout>) {
  return (
    <CompanyLayout
      desktopNavigation={<CompanyRail showSidebar={props.showSidebar} />}
      updateControl={<DesktopUpdateControl />}
    >
      <DesktopThreadLayout {...props} />
    </CompanyLayout>
  );
}
