import { useEffect, useLayoutEffect, useState, useSyncExternalStore, type ComponentProps } from "react";
import { Link, useLocation, useNavigate } from "@tanstack/react-router";
import { EnvironmentId, ThreadId } from "@stock/contracts";
import { CompanyLayout, useCompanyScopeKey, useLocalSeatThreads, type LocalSeatThread } from "#company";
import { AppSidebarLayout as StockLayout } from "~upstream/components/AppSidebarLayout";
import { appAtomRegistry } from "~/rpc/atomRegistry";
import { environmentThreadShells } from "~/state/threads";
import {
  readStockEnvironment, releaseStockSeat, selectStockSeat, subscribeStockEnvironment,
} from "../lib/stock-ipc";
import { sections } from "../../company-routes/_chat.company";
import { setStockDraftScope } from "../lib/stock-drafts";
import styles from "../../company/surfaces.css?url";

function useBoundThreads(environmentId: string | undefined) {
  const atom = environmentId ? environmentThreadShells.environmentThreadsAtom(EnvironmentId.make(environmentId)) : null;
  return useSyncExternalStore(
    (notify) => atom ? appAtomRegistry.subscribe(atom, notify) : () => {},
    () => atom ? appAtomRegistry.get(atom) : undefined,
  );
}

function CompanyRail() {
  const seats = useLocalSeatThreads();
  const navigate = useNavigate();
  const environmentId = useSyncExternalStore(subscribeStockEnvironment, readStockEnvironment);
  const threads = useBoundThreads(environmentId);
  const [selection, setSelection] = useState<LocalSeatThread>();
  const [failed, setFailed] = useState(false);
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
        {failed && <span role="status">Local thread unavailable</span>}
      </nav>
    </>
  );
}

function DesktopThreadLayout(props: ComponentProps<typeof StockLayout>) {
  const environmentId = useSyncExternalStore(subscribeStockEnvironment, readStockEnvironment);
  const pathname = useLocation({ select: (location) => location.pathname });
  const navigate = useNavigate();
  const matchingThread = pathname.split("/")[1] === environmentId;
  const showPage = pathname.startsWith("/company/") || pathname === "/settings" ||
    pathname.startsWith("/settings/") || pathname === "/usage" || matchingThread;
  const draftScope = useCompanyScopeKey(environmentId);
  useLayoutEffect(() => {
    setStockDraftScope(draftScope);
    return () => setStockDraftScope(undefined);
  }, [draftScope]);
  useEffect(() => {
    if (!showPage) void navigate({ to: "/company/channels", replace: true });
  }, [navigate, showPage]);
  return (
    <div className="company-stock-body relative min-h-0 flex-1 overflow-hidden">
      <StockLayout showSidebar={props.showSidebar !== false && Boolean(environmentId)}>
        {showPage ? props.children : null}
      </StockLayout>
    </div>
  );
}

export function AppSidebarLayout(props: ComponentProps<typeof StockLayout>) {
  if (window.location.protocol !== "app:" || window.location.host !== "commonswarm") {
    return <StockLayout {...props} />;
  }
  return (
    <CompanyLayout desktopNavigation={<CompanyRail />}>
      <DesktopThreadLayout {...props} />
    </CompanyLayout>
  );
}
