import { useEffect, useMemo, useRef, useState } from "react";
import {
  MCP_APP_DEFAULT_HEIGHT_PX,
  MCP_APP_OPAQUE_SANDBOX,
  McpAppFrameBridge,
  buildSandboxedMcpAppDocument,
  type McpAppFramePolicy,
} from "../../../../packages/upstream-orchestration/src/index.ts";

export interface McpAppFrameProps {
  readonly frameSessionId: string;
  readonly connectorId: string;
  readonly connectorLabel: string;
  readonly html: string;
  readonly policy?: McpAppFramePolicy;
  readonly theme: "dark" | "light";
  readonly onApprovedToolCall: (input: {
    readonly frameSessionId: string;
    readonly connectorId: string;
    readonly toolName: string;
    readonly arguments: Record<string, unknown>;
  }) => Promise<{ readonly content: readonly { readonly type: "text"; readonly text: string }[]; readonly isError?: boolean }>;
}

type HeightBucket = "xs" | "sm" | "md" | "lg" | "xl";

function heightToBucket(heightPx: number): HeightBucket {
  if (heightPx <= 180) return "xs";
  if (heightPx <= 320) return "sm";
  if (heightPx <= 520) return "md";
  if (heightPx <= 840) return "lg";
  return "xl";
}

function createFrameProof(): string {
  const bytes = new Uint8Array(24);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Opaque sandboxed iframe host for MCP Apps (Gates 17, 18).
 * - Uses `sandbox="allow-scripts"` ONLY (no same-origin, navigation, popups, forms, or downloads).
 * - Injects default-deny CSP via `buildSandboxedMcpAppDocument`.
 * - Bridges messages exclusively over a per-frame validated `MessageChannel`.
 * - Zero inline JSX styles; height adapts via discrete CSS token buckets.
 */
export function McpAppFrame({
  frameSessionId,
  connectorId,
  connectorLabel,
  html,
  policy,
  theme,
  onApprovedToolCall,
}: McpAppFrameProps) {
  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const onApprovedToolCallRef = useRef(onApprovedToolCall);
  onApprovedToolCallRef.current = onApprovedToolCall;

  const [heightBucket, setHeightBucket] = useState<HeightBucket>(() => heightToBucket(MCP_APP_DEFAULT_HEIGHT_PX));
  const [buildError, setBuildError] = useState<string | null>(null);

  const frameProof = useMemo(() => createFrameProof(), [frameSessionId, connectorId]);

  const documentHtml = useMemo(() => {
    try {
      setBuildError(null);
      return buildSandboxedMcpAppDocument({ html, ...(policy ? { policy } : {}), frameProof });
    } catch (err) {
      setBuildError(err instanceof Error ? err.message : "Blocked unsafe MCP App document.");
      return null;
    }
  }, [html, policy, frameProof]);

  const [frameDocument, setFrameDocument] = useState<{ html: string; url: string } | null>(null);
  const frameUrl = frameDocument?.html === documentHtml ? frameDocument?.url : undefined;
  useEffect(() => {
    if (!documentHtml) {
      setFrameDocument(null);
      return;
    }
    const url = URL.createObjectURL(new Blob([documentHtml], { type: "text/html" }));
    setFrameDocument({ html: documentHtml, url });
    return () => URL.revokeObjectURL(url);
  }, [documentHtml]);

  useEffect(() => {
    if (!frameUrl) return;
    let activePort: MessagePort | null = null;
    let bridge: McpAppFrameBridge | null = null;

    const handleWindowMessage = (event: MessageEvent) => {
      const expectedSource = iframeRef.current?.contentWindow;
      if (!expectedSource || event.source !== expectedSource) return;

      if (!bridge) {
        bridge = new McpAppFrameBridge({
          frameSessionId,
          frameProof,
          connectorId,
          expectedSource,
          theme,
          onSizeChange: (clampedPx) => setHeightBucket(heightToBucket(clampedPx)),
          onApprovedToolCall: (input) => onApprovedToolCallRef.current(input),
        });
      }

      if (!bridge.acceptHandshake({ source: event.source, data: event.data, ports: event.ports })) {
        return;
      }

      const port = event.ports[0];
      if (!port) return;
      activePort = port;
      port.onmessage = (portEvent: MessageEvent) => {
        const currentBridge = bridge;
        if (!currentBridge) return;
        void currentBridge.handlePortMessage(portEvent.data, frameProof).then((response) => {
          try {
            port.postMessage(response);
          } catch {
            // Port already closed.
          }
        });
      };
      port.start();
    };

    window.addEventListener("message", handleWindowMessage);
    return () => {
      window.removeEventListener("message", handleWindowMessage);
      if (activePort) {
        activePort.onmessage = null;
        try {
          activePort.close();
        } catch {
          // Ignore close errors.
        }
      }
      bridge?.dispose();
    };
  }, [frameUrl, frameSessionId, frameProof, connectorId, theme]);

  if (buildError || !documentHtml) {
    return (
      <div data-slot="mcp-app-frame-error" role="alert">
        {buildError ?? "MCP App frame blocked."}
      </div>
    );
  }

  return (
    <div data-slot="mcp-app-frame" data-connector-id={connectorId}>
      <div data-slot="mcp-app-frame-bar">
        <span data-slot="mcp-app-frame-label">{connectorLabel}</span>
      </div>
      <iframe
        ref={iframeRef}
        title={`${connectorLabel} app`}
        sandbox={MCP_APP_OPAQUE_SANDBOX}
        referrerPolicy="no-referrer"
        src={frameUrl}
        data-slot="mcp-app-frame-iframe"
        data-height-bucket={heightBucket}
      />
    </div>
  );
}
