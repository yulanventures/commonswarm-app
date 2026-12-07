import type { EnvironmentCapabilities } from "../../../../packages/contracts/src/index.ts";

export type LocalExecutionTab = "runs" | "worktrees" | "diffs" | "terminal";

export function visibleLocalExecutionTabs(capabilities: EnvironmentCapabilities): readonly LocalExecutionTab[] {
  const tabs: LocalExecutionTab[] = [];
  if (capabilities.supportsAcpProviders) tabs.push("runs");
  if (capabilities.supportsLocalWorktrees) tabs.push("worktrees");
  if (capabilities.supportsInlineDiffs) tabs.push("diffs");
  if (capabilities.supportsTerminal) tabs.push("terminal");
  return tabs;
}

export function hasAnyLocalExecutionCapability(capabilities: EnvironmentCapabilities): boolean {
  return visibleLocalExecutionTabs(capabilities).length > 0;
}
