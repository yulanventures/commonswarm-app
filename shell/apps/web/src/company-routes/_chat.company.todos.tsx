import { createFileRoute } from "@tanstack/react-router";
import { RoutedCompanyPage } from "./-RoutedCompanyPage.tsx";

export const Route = createFileRoute("/_chat/company/todos")({
  component: () => <RoutedCompanyPage surface="todos" />,
});
