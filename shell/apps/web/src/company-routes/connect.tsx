import { createFileRoute } from "@tanstack/react-router";

export const Route = createFileRoute("/connect")({
  component: () => <main className="p-6">This link is unavailable.</main>,
});
