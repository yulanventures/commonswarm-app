import { ExternalLinkIcon, ShieldCheckIcon } from "lucide-react";
import { useState } from "react";
import type { McpSignInNoticeView } from "../../../../packages/upstream-orchestration/src/index.ts";
import { Button, StatusPill } from "../kit/index.ts";

export interface McpSignInCardProps {
  readonly notice: McpSignInNoticeView;
  readonly disabled?: boolean;
  readonly onLaunchSystemBrowserSignIn: (notice: McpSignInNoticeView) => void | Promise<void>;
  readonly onDismiss?: (noticeId: string) => void;
}

/**
 * Inline in-chat connector sign-in card (Gates 9, 10, 11).
 * Displays verified connector identity, issuer, resource, and requested scopes,
 * and launches OAuth 2.1 + PKCE S256 in the system browser only from an explicit
 * owner button click. Never holds or renders tokens, codes, or verifiers.
 */
export function McpSignInCard({
  notice,
  disabled = false,
  onLaunchSystemBrowserSignIn,
  onDismiss,
}: McpSignInCardProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleLaunch = async () => {
    if (disabled || busy) return;
    setBusy(true);
    setError(null);
    try {
      await onLaunchSystemBrowserSignIn(notice);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start browser sign-in.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      data-slot="mcp-signin-card"
      data-connector-id={notice.connectorId}
      aria-label={`Sign in to ${notice.connectorLabel}`}
    >
      <div data-slot="mcp-signin-head">
        <div data-slot="mcp-signin-title-group">
          <ShieldCheckIcon className="size-4" aria-hidden="true" />
          <span data-slot="mcp-signin-title">{notice.connectorLabel}</span>
        </div>
        <StatusPill tone="needs-you">Sign in required</StatusPill>
      </div>

      <dl data-slot="mcp-signin-meta">
        <div data-slot="mcp-signin-meta-row">
          <dt data-slot="mcp-signin-meta-key">Issuer</dt>
          <dd data-slot="mcp-signin-meta-val">{notice.issuer}</dd>
        </div>
        <div data-slot="mcp-signin-meta-row">
          <dt data-slot="mcp-signin-meta-key">Resource</dt>
          <dd data-slot="mcp-signin-meta-val">{notice.resource}</dd>
        </div>
        <div data-slot="mcp-signin-meta-row">
          <dt data-slot="mcp-signin-meta-key">Scopes</dt>
          <dd data-slot="mcp-signin-meta-val">
            {notice.scopes.length > 0 ? notice.scopes.join(", ") : "None"}
          </dd>
        </div>
      </dl>

      {error ? (
        <p role="alert" data-slot="mcp-signin-error">
          {error}
        </p>
      ) : null}

      <div data-slot="mcp-signin-actions">
        <Button
          tone="primary"
          size="xs"
          type="button"
          disabled={disabled || busy}
          data-mcp-signin-launch=""
          onClick={() => void handleLaunch()}
        >
          <ExternalLinkIcon className="size-3.5" aria-hidden="true" />
          <span>{busy ? "Opening browser…" : "Sign in in browser"}</span>
        </Button>
        {onDismiss ? (
          <Button
            tone="quiet"
            size="xs"
            type="button"
            disabled={busy}
            data-mcp-signin-dismiss=""
            onClick={() => onDismiss(notice.noticeId)}
          >
            Dismiss
          </Button>
        ) : null}
      </div>
    </section>
  );
}
