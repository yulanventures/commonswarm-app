import { createFileRoute } from "@tanstack/react-router";
import { CompanyLayout, CompanySettingsPage, useDesktopCompanyLayout } from "#company";

function Page() {
  const page = <CompanySettingsPage section="local-providers" />;
  return useDesktopCompanyLayout() ? page : <CompanyLayout>{page}</CompanyLayout>;
}

export const Route = createFileRoute("/_chat/settings/local-providers")({ component: Page });
