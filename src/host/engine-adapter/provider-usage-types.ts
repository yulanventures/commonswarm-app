export const LOCAL_PROVIDER_NAMES = {
  codex: "Codex", claudeAgent: "Claude Code", antigravity: "Antigravity",
  grok: "Grok", muse: "Muse", cursor: "Cursor", opencode: "OpenCode",
  kiro: "Kiro", pi: "Pi", fx: "Fx", gemini: "Gemini", hermes: "Hermes", openclaw: "OpenClaw",
} as const;

export interface LocalProviderUsage {
  driver: keyof typeof LOCAL_PROVIDER_NAMES;
  installed: boolean;
  enabled: boolean;
  updateStatus: "queued" | "running" | "failed" | null;
  version: string | null;
  latestVersion: string | null;
  advisory: "current" | "behind_latest" | "checks_off" | "unknown";
  meterStatus: "access_required" | "zero_spend_cap" | null;
  windows: { kind: "session" | "weekly" | "monthly" | "other"; usedPercent: number; resetsAt: string | null }[];
}

export interface BrokerProviderUsageSnapshot {
  workspaceRoot: string;
  providers: (LocalProviderUsage & { instanceId: string })[];
}
