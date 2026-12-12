import { useAtomValue } from "@effect/atom-react";
import { Link } from "@tanstack/react-router";
import type { ComponentProps } from "react";
import { useDesktopCompanyLayout } from "#company";
import { McpSignInCard as StockMcpSignInCard } from "~upstream/components/chat/McpSignInCard";
import { threadEnvironment } from "~/state/threads";

export function McpSignInCard(props: ComponentProps<typeof StockMcpSignInCard>) {
  const company = useDesktopCompanyLayout();
  // Only the local owner's session is granted MCP sign-in; anyone else goes to Connectors.
  const allowed = useAtomValue(threadEnvironment.mcpSignInStart.permissionAtom(props.environmentId));
  if (!company || allowed) return <StockMcpSignInCard {...props} />;
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <span>{props.server} needs sign-in.</span>
      <Link to="/settings/tools" search={{ machine: props.environmentId }} hash={props.server}>Open Connectors</Link>
    </div>
  );
}
