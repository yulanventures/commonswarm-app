import { Link, Outlet, createFileRoute } from "@tanstack/react-router";
import { CompanyLayout, useDesktopCompanyLayout } from "#company";
import styles from "../company/surfaces.css?url";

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
      <link rel="stylesheet" href={styles} />
      <nav aria-label="Company" className="flex flex-wrap gap-3 px-3 py-2">
        {sections.map(([surface, label]) => (
          <Link
            key={surface}
            to={`/company/${surface}`}
            activeProps={{ className: "font-semibold underline" }}
          >
            {label}
          </Link>
        ))}
      </nav>
      <Outlet />
    </CompanyLayout>
  );
}
