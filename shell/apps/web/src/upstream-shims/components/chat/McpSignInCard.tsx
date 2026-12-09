import { Link } from "@tanstack/react-router";
import type { ComponentProps } from "react";
import { useDesktopCompanyLayout } from "#company";
import { McpSignInCard as StockMcpSignInCard } from "~upstream/components/chat/McpSignInCard";

export function McpSignInCard(props: ComponentProps<typeof StockMcpSignInCard>) {
  return useDesktopCompanyLayout() ? (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <span>{props.server} needs sign-in.</span>
      <Link to="/settings/tools" search={{ machine: props.environmentId }} hash={props.server}>Open Connectors</Link>
    </div>
  ) : <StockMcpSignInCard {...props} />;
}
