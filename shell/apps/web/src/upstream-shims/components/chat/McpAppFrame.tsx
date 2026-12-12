import type { EnvironmentId, ThreadId, TurnItemId } from "@stock/contracts";
import type { McpAppReference } from "@stock/shared/mcpApp";
import { useEffect, useMemo, useState } from "react";
import { useLongLivedAssetUrl } from "~/assets/longLivedAssetUrls";
import { requestConfirmDialog } from "~/confirmDialog";
import { useTheme } from "~/hooks/useTheme";
import { mcpAppEnvironment } from "~/state/mcpApps";
import { useAtomCommand } from "~/state/use-atom-command";
import { McpAppFrame as SandboxedMcpAppFrame } from "../../../mcp/McpAppFrame";

/** The most HTML one app document may hold; a larger document is never rendered. */
const MAX_MCP_APP_HTML_BYTES = 2 * 1024 * 1024;

interface McpAppFrameProps {
  readonly environmentId: EnvironmentId | null;
  readonly threadId: ThreadId;
  readonly conversationThreadId?: ThreadId;
  readonly itemId: TurnItemId;
  readonly revision?: unknown;
  readonly app: McpAppReference;
  readonly onSendMessage?: unknown;
  readonly awaitingUser?: boolean;
  readonly onFullscreenChange?: (fullscreen: boolean) => void;
}

type ToolCallResult = {
  readonly content: readonly { readonly type: "text"; readonly text: string }[];
  readonly isError?: boolean;
};

function textContent(value: unknown): ToolCallResult {
  const record = value !== null && typeof value === "object" ? value as Record<string, unknown> : {};
  const content = Array.isArray(record.content)
    ? record.content.flatMap((entry) =>
        entry !== null && typeof entry === "object" && (entry as { type?: unknown }).type === "text" &&
          typeof (entry as { text?: unknown }).text === "string"
          ? [{ type: "text" as const, text: (entry as { text: string }).text }]
          : [])
    : [];
  return { content, ...(record.isError === true ? { isError: true } : {}) };
}

/**
 * Stock MCP App rows render in CommonSwarm's own sandboxed frame: the document is read here by
 * the app shell, then handed to an opaque `allow-scripts` frame with a default-deny policy and a
 * per-frame message channel. The engine's asset URL never loads inside a frame.
 */
export function McpAppFrame({ environmentId, threadId, itemId, app }: McpAppFrameProps) {
  const documentId = useMemo(() => crypto.randomUUID(), [app.attachmentId]);
  const resource = useMemo(() => ({
    _tag: "attachment" as const,
    attachmentId: app.attachmentId,
    renderIntent: "mcp-app" as const,
    mcpAppDocumentId: documentId,
  }), [app.attachmentId, documentId]);
  const asset = useLongLivedAssetUrl(environmentId, resource);
  const url = asset._tag === "Success" ? asset.url : null;
  const [html, setHtml] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);
  const { resolvedTheme } = useTheme();
  const callTool = useAtomCommand(mcpAppEnvironment.callTool, { reportFailure: false });

  useEffect(() => {
    if (!url) return;
    const stop = new AbortController();
    setHtml(null);
    setFailed(false);
    void (async () => {
      try {
        const response = await fetch(url, { signal: stop.signal, credentials: "omit", cache: "no-store" });
        if (!response.ok) throw new Error("unavailable");
        const bytes = await response.arrayBuffer();
        if (bytes.byteLength > MAX_MCP_APP_HTML_BYTES) throw new Error("too large");
        if (!stop.signal.aborted) setHtml(new TextDecoder().decode(bytes));
      } catch {
        if (!stop.signal.aborted) setFailed(true);
      }
    })();
    return () => stop.abort();
  }, [url]);

  if (asset._tag === "Failure" || failed) return <p className="p-4">App unavailable.</p>;
  if (html === null || !environmentId) return null;
  return (
    <SandboxedMcpAppFrame
      frameSessionId={`${itemId}:${documentId}`}
      connectorId={app.server}
      connectorLabel={app.server}
      html={html}
      theme={resolvedTheme === "dark" ? "dark" : "light"}
      onApprovedToolCall={async ({ toolName, arguments: args }) => {
        const confirmed = await (requestConfirmDialog(`Run ${toolName} from ${app.server}?`) ?? Promise.resolve(false));
        if (!confirmed) return { content: [{ type: "text", text: "Declined." }], isError: true };
        const result = await callTool({ environmentId, input: { threadId, itemId, name: toolName, arguments: args } });
        return result._tag === "Failure"
          ? { content: [{ type: "text", text: "Tool call failed." }], isError: true }
          : textContent(result.value);
      }}
    />
  );
}
