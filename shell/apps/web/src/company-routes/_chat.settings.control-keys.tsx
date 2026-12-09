import { createFileRoute } from "@tanstack/react-router";
import { CompanyLayout, CompanySettingsPage, useDesktopCompanyLayout } from "#company";

function Page() {
  const page = <CompanySettingsPage section="control-keys" />;
  return useDesktopCompanyLayout() ? page : <CompanyLayout>{page}</CompanyLayout>;
}

export const Route = createFileRoute("/_chat/settings/control-keys")({ component: Page });
