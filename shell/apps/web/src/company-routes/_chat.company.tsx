import { Outlet, createFileRoute } from "@tanstack/react-router";
import { CompanyLayout, useDesktopCompanyLayout } from "#company";

export const Route = createFileRoute("/_chat/company")({
  component: CompanyRoute,
});

export const sections = [
  ["channels", "Channels"],
  ["dms", "Direct messages"],
  ["todos", "To-dos"],
  ["files", "Files"],
  ["brain", "Brain"],
  ["roster", "Roster"],
] as const;

function CompanyRoute() {
  if (useDesktopCompanyLayout()) return <Outlet />;
  return (
    <CompanyLayout>
      <Outlet />
    </CompanyLayout>
  );
}
