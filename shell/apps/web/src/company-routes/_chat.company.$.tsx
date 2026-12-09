import { createFileRoute, redirect } from "@tanstack/react-router";

export const Route = createFileRoute("/_chat/company/$")({
  beforeLoad: () => {
    throw redirect({ to: "/company/channels", replace: true });
  },
});
