/**
 * Stock settings search rows whose controls stay closed on CommonSwarm Desktop: guest links, the
 * MCP gateway and workflows betas, the Labs rows the lean panel leaves out, Simlock and remote
 * device sources, and every row of the Sharing & access and Environments pages, whose access
 * writes have no CommonSwarm route, and the Browser page, whose profile and agent access controls stay closed.
 */
export const STOCK_OMITTED_SETTING_IDS: ReadonlySet<string> = new Set([
  "guest-links", "mcp-gateway-beta", "workflows-beta", "workflow-skipped-runs", "thread-groups",
  "prompt-suggestions-beta", "worktree-fast-checkout", "agent-feedback", "simlock-hosts", "device-sources",
  "environment-icon", "network-access", "tailscale-https", "wsl-backend", "t3-connect", "mcp-url",
  "connect-device-approval", "hold-webhooks-while-offline", "publish-agent-activity", "preview-tunnel",
  "connections-environment", "local-environment", "linked-environments", "remote-environments", "load-balancing",
  "pull-request-routing",
  // Server preview exposes no profile management or agent access settings writes.
  "agent-browser-access", "browser-auto-show-floating-preview", "browser-default-appearance",
  "browser-default-profile", "browser-default-viewport", "browser-default-zoom", "browser-link-target",
  "browser-profiles", "browser-recording-frame-rate", "browser-recording-key-presses",
  "browser-recording-mouse-presses", "browser-search-engine",
]);

export function isStockOmittedSetting(id: string): boolean {
  return STOCK_OMITTED_SETTING_IDS.has(id);
}
