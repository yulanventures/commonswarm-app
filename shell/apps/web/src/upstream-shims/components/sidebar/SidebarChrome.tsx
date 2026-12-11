import { memo } from "react";
import { SidebarFooter } from "../ui/sidebar";
import { SidebarProviderUpdatePill } from "./SidebarProviderUpdatePill";
import { SidebarThreadUndoNotice } from "./SidebarThreadUndoNotice";
import { SidebarUpdateArchitectureWarning, SidebarUpdatePill } from "./SidebarUpdatePill";
import { useCommonSwarmSidebarSlots } from "../../lib/stock-sidebar-slots";

export const SidebarChromeHeader = memo(function SidebarChromeHeader(_props: {
  isElectron: boolean;
}) {
  const slots = useCommonSwarmSidebarSlots();
  return <>{slots?.header ?? null}</>;
});

export function SidebarBrandWidthProbe(_props: {
  isElectron: boolean;
  onWidthChange: (width: number) => void;
}) {
  return null;
}

export const SidebarChromeFooter = memo(function SidebarChromeFooter() {
  const slots = useCommonSwarmSidebarSlots();
  return (
    <SidebarFooter className="gap-1.5 border-hairline border-t px-3 py-2">
      <div data-slot="sidebar-provider-updates" className="flex flex-col gap-1.5 empty:hidden">
        <SidebarProviderUpdatePill />
        <SidebarUpdateArchitectureWarning />
      </div>
      <div className="flex min-h-8 flex-row items-center justify-between gap-2">
        {slots?.footerLeft ?? null}
        <div className="flex shrink-0 items-center gap-1.5">
          <ul className="m-0 flex list-none items-center gap-1 p-0 empty:hidden">
            <SidebarThreadUndoNotice />
            {slots?.footerRight === undefined ? <SidebarUpdatePill /> : null}
          </ul>
          {slots?.footerRight ? (
            <div className="flex shrink-0 items-center">{slots.footerRight}</div>
          ) : null}
        </div>
      </div>
    </SidebarFooter>
  );
});
