import { createFileRoute } from "@tanstack/react-router";
import { RoutedCompanyPage } from "./-RoutedCompanyPage.tsx";

export const Route = createFileRoute("/_chat/company/roster")({
  validateSearch: (search: Record<string, unknown>): { agent?: string } =>
    typeof search.agent === "string" ? { agent: search.agent } : {},
  component: RosterRoute,
});

function RosterRoute() {
  const { agent } = Route.useSearch();
  return <RoutedCompanyPage surface="roster" linkedAgentId={agent ?? null} />;
}
