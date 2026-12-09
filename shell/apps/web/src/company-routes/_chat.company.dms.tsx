import { createFileRoute } from "@tanstack/react-router";
import { RoutedCompanyPage } from "./-RoutedCompanyPage.tsx";

export const Route = createFileRoute("/_chat/company/dms")({
  component: () => <RoutedCompanyPage surface="dms" />,
});
