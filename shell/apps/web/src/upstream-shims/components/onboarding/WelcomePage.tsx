import type { ScopedProjectRef } from "@stock/contracts";
import { Link } from "@tanstack/react-router";
export function WelcomePage(_props: Record<string, unknown> & { onDone?: (projectRef?: ScopedProjectRef) => void }) {
  return <main className="p-6"><h1>CommonSwarm</h1><Link to="/">Threads</Link></main>;
}
