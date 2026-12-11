import * as React from "react";
import { ScrollArea } from "~/components/ui/scroll-area";
import { cn } from "~/lib/utils";
import { useCommonSwarmSidebarSlots } from "../../lib/stock-sidebar-slots";

export * from "~upstream/components/ui/sidebar";

export function SidebarContent({
  className,
  fixedHeader,
  prelude,
  postlude,
  children,
  ...props
}: React.ComponentProps<"div"> & {
  fixedHeader?: React.ReactNode;
  prelude?: React.ReactNode;
  postlude?: React.ReactNode;
}) {
  const slots = useCommonSwarmSidebarSlots();
  const unified = slots !== null;
  const resolvedPrelude = prelude ?? slots?.prelude ?? null;
  const resolvedPostlude = postlude ?? slots?.postlude ?? null;

  const contentBody = unified ? (
    <>
      {resolvedPrelude}
      {fixedHeader ? (
        <div data-slot="sidebar-agents-header" className="w-full shrink-0">
          {fixedHeader}
        </div>
      ) : null}
      <div
        data-slot="sidebar-upstream-threads"
        data-cs-has-threads={slots.hasUpstreamThreads ? "true" : "false"}
        data-cs-hide-threads={slots.hideUpstreamThreads ? "true" : "false"}
        className="flex min-w-0 flex-col"
      >
        {children}
      </div>
      {resolvedPostlude}
    </>
  ) : (
    <>
      {resolvedPrelude}
      {children}
      {resolvedPostlude}
    </>
  );

  const wrappedBody =
    unified && slots.wrapScrollContent ? slots.wrapScrollContent(contentBody) : contentBody;

  return (
    <>
      {!unified && fixedHeader ? <div className="w-full shrink-0">{fixedHeader}</div> : null}
      <ScrollArea
        hideScrollbars
        scrollFade
        scrollFadePadding={false}
        viewportTabIndex={-1}
        className="h-auto min-h-0 flex-1 [&>[data-slot=scroll-area-viewport]]:[--fade-size:0.75rem]"
      >
        <div
          className={cn(
            "flex w-full min-w-0 flex-col overflow-x-clip [overflow-anchor:none] group-data-[collapsible=icon]:overflow-hidden [&>[data-sidebar=group]+[data-sidebar=group]]:pt-0",
            !unified && fixedHeader && "[&>[data-sidebar=group]:first-child]:pt-0",
            className,
          )}
          data-sidebar="content"
          data-slot="sidebar-content"
          data-cs-unified={unified ? "true" : undefined}
          {...props}
        >
          {wrappedBody}
        </div>
      </ScrollArea>
    </>
  );
}
