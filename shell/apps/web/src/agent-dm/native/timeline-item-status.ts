import type { OrchestrationV2TurnItem as Item } from "../../../../../packages/upstream-orchestration/src/index.ts";

export type NativeTimelineTone = "neutral" | "warning" | "error";

export interface NativeTimelineItemPresentation {
  readonly label: string;
  readonly statusLabel: string | null;
  readonly tone: NativeTimelineTone;
  readonly detailText: string | null;
  readonly helperNote: string | null;
  readonly isMcpStartupFailure: boolean;
  /** The MCP server an MCP failure names, when its text names one. */
  readonly serverName: string | null;
}

const MCP_FAILURE_RE =
  /\bmcp\b[^\n]*(?:failed to start|startup fail|could not start|unavailable|connection failed|disconnected|timed out|error)\b|(?:failed to start|could not start)[^\n]*\bmcp\b/i;

const GENERIC_FAILURE_RE =
  /\b(?:failed to start|could not start|startup failed|failed|error)\b/i;

/** Engine MCP servers. They are not workspace connectors, so Settings has no row for them. */
const BUILT_IN_MCP_SERVER_NAMES: ReadonlySet<string> = new Set(["t3-code", "t3-code-direct"]);

const MCP_SERVER_NAME_RE = /\bmcp\s+(?:server|client(?:\s+for)?)\s+[`'"]?([a-z0-9][a-z0-9_.@/-]*)/i;

/** Words that follow "MCP server" in a failure sentence that names no server. */
const NOT_A_SERVER_NAME: ReadonlySet<string> = new Set([
  "connection",
  "could",
  "did",
  "disconnected",
  "error",
  "failed",
  "has",
  "is",
  "not",
  "startup",
  "timed",
  "unavailable",
  "was",
]);

export function isBuiltInMcpServerName(serverName: string): boolean {
  return BUILT_IN_MCP_SERVER_NAMES.has(serverName.trim().toLowerCase());
}

/** The server an MCP failure names ("MCP server linear failed to start"), title first. */
export function parseMcpServerName(title?: string | null, detail?: string | null): string | null {
  for (const text of [title, detail]) {
    const name = MCP_SERVER_NAME_RE.exec(text ?? "")?.[1]?.replace(/[./-]+$/, "") ?? "";
    if (name && !NOT_A_SERVER_NAME.has(name.toLowerCase())) return name;
  }
  return null;
}

export function isMcpStartupFailureText(title?: string | null, detail?: string | null): boolean {
  const combined = `${title ?? ""}\n${detail ?? ""}`;
  return MCP_FAILURE_RE.test(combined);
}

function normalizeStatusLabel(status: string | null | undefined): string | null {
  switch (status) {
    case "pending":
      return "Pending";
    case "running":
      return "Running";
    case "waiting":
      return "Waiting";
    case "completed":
      return "Completed";
    case "failed":
      return "Failed";
    case "cancelled":
      return "Cancelled";
    case "interrupted":
      return "Interrupted";
    case "idle":
    default:
      return status ? status.replaceAll("_", " ") : null;
  }
}

function mcpFailurePresentation(label: string, detailText: string | null): NativeTimelineItemPresentation {
  return {
    label,
    statusLabel: "Failed",
    tone: "warning",
    detailText: detailText && detailText.trim() !== label.trim() ? detailText.trim() : null,
    helperNote: "This optional MCP server did not start. The agent can still answer without it.",
    isMcpStartupFailure: true,
    serverName: parseMcpServerName(label, detailText),
  };
}

/**
 * Classifies non-message native OrchestrationV2 timeline items so startup warnings,
 * system notices, and provider errors render with truthful status labels (never
 * mislabeling an MCP startup failure or error as "completed").
 */
export function classifyNativeTimelineItem(item: Item): NativeTimelineItemPresentation {
  if (item.type === "system_notice") {
    const title = item.title?.trim() || "";
    const message = item.message?.trim() || "";
    const label = title || message || "System notice";
    if (isMcpStartupFailureText(title, message)) {
      return mcpFailurePresentation(label, message || null);
    }
    const detailText = message && message !== label ? message : null;
    if (item.level === "error" || item.status === "failed") {
      return {
        label,
        statusLabel: "Failed",
        tone: "error",
        detailText,
        helperNote: null,
        isMcpStartupFailure: false,
        serverName: null,
      };
    }
    if (item.level === "warning" || GENERIC_FAILURE_RE.test(label)) {
      return {
        label,
        statusLabel: GENERIC_FAILURE_RE.test(label) ? "Failed" : "Warning",
        tone: "warning",
        detailText,
        helperNote: null,
        isMcpStartupFailure: false,
        serverName: null,
      };
    }
    return {
      label,
      statusLabel: "Notice",
      tone: "neutral",
      detailText,
      helperNote: null,
      isMcpStartupFailure: false,
      serverName: null,
    };
  }

  if (item.type === "error") {
    const title = item.title?.trim() || "";
    const message = item.failure.message.trim();
    const label = title || message || "Turn failed";
    if (isMcpStartupFailureText(title, message)) {
      return mcpFailurePresentation(label, message);
    }
    const parts: string[] = [];
    if (message && message !== label) parts.push(message);
    if (item.failure.code) parts.push(`Code: ${item.failure.code}`);
    if (item.retry) {
      parts.push(`Retry ${item.retry.attempt} of ${item.retry.maxAttempts}`);
    }
    return {
      label,
      statusLabel: "Failed",
      tone: "error",
      detailText: parts.length > 0 ? parts.join("\n") : null,
      helperNote: null,
      isMcpStartupFailure: false,
      serverName: null,
    };
  }

  if (item.type === "notification") {
    const summary = item.summary.trim() || item.title?.trim() || "Notification";
    const detail = item.detail?.trim() || null;
    if (isMcpStartupFailureText(summary, detail)) {
      return mcpFailurePresentation(summary, detail);
    }
    if (item.outcome === "failed" || item.status === "failed") {
      return {
        label: summary,
        statusLabel: "Failed",
        tone: "error",
        detailText: detail && detail !== summary ? detail : null,
        helperNote: null,
        isMcpStartupFailure: false,
        serverName: null,
      };
    }
    if (item.outcome === "cancelled" || item.status === "cancelled") {
      return {
        label: summary,
        statusLabel: "Cancelled",
        tone: "warning",
        detailText: detail && detail !== summary ? detail : null,
        helperNote: null,
        isMcpStartupFailure: false,
        serverName: null,
      };
    }
    if (item.outcome === "updated") {
      return {
        label: summary,
        statusLabel: "Updated",
        tone: "neutral",
        detailText: detail && detail !== summary ? detail : null,
        helperNote: null,
        isMcpStartupFailure: false,
        serverName: null,
      };
    }
    return {
      label: summary,
      statusLabel: item.outcome === "completed" ? "Completed" : normalizeStatusLabel(item.status),
      tone: "neutral",
      detailText: detail && detail !== summary ? detail : null,
      helperNote: null,
      isMcpStartupFailure: false,
      serverName: null,
    };
  }

  const label = item.title?.trim() || item.type.replaceAll("_", " ");
  if (isMcpStartupFailureText(label, null)) {
    return mcpFailurePresentation(label, null);
  }
  if (item.status === "failed" || GENERIC_FAILURE_RE.test(label)) {
    return {
      label,
      statusLabel: "Failed",
      tone: item.status === "failed" ? "error" : "warning",
      detailText: null,
      helperNote: null,
      isMcpStartupFailure: false,
      serverName: null,
    };
  }
  return {
    label,
    statusLabel: normalizeStatusLabel(item.status),
    tone: "neutral",
    detailText: null,
    helperNote: null,
    isMcpStartupFailure: false,
    serverName: null,
  };
}
