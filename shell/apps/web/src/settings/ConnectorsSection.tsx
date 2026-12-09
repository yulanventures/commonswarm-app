import { ExternalLinkIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  MCP_CONNECTOR_PRESETS,
  type McpConnectorDraftInput,
  type McpConnectorPresetItem,
  type McpConnectorView,
  type McpToolGrantMode,
} from "../../../../packages/upstream-orchestration/src/index.ts";
import { Button, StatusPill, Switch } from "../kit/index.ts";
import { McpConnectorDialog } from "../mcp/McpConnectorDialog.tsx";
import {
  nextConnectorFocusStep,
  resolveFocusedConnectorId,
  type ConnectorFocusRequest,
} from "./connector-focus.ts";

export interface ConnectorsSectionProps {
  readonly connectors: readonly McpConnectorView[];
  readonly isLocalDesktopOwner: boolean;
  readonly onAddPreset: (preset: McpConnectorPresetItem) => void | Promise<void>;
  readonly onAddCustom: (draft: McpConnectorDraftInput) => void | Promise<void>;
  readonly onToggleConnector: (connectorId: string, enabled: boolean) => void | Promise<void>;
  readonly onStartSignIn: (connectorId: string) => void | Promise<void>;
  readonly onRevokeSignIn: (connectorId: string) => void | Promise<void>;
  readonly onRemoveConnector: (connectorId: string) => void | Promise<void>;
  readonly onSetToolGrant: (
    connectorId: string,
    toolName: string,
    mode: McpToolGrantMode,
  ) => void | Promise<void>;
  /** Scrolls to and focuses one connector's row, or the heading when no row matches. */
  readonly focus?: ConnectorFocusRequest | null;
}

export function ConnectorsSection({
  connectors,
  isLocalDesktopOwner,
  onAddPreset,
  onAddCustom,
  onToggleConnector,
  onStartSignIn,
  onRevokeSignIn,
  onRemoveConnector,
  onSetToolGrant,
  focus = null,
}: ConnectorsSectionProps) {
  const [dialogOpen, setDialogOpen] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const sectionRef = useRef<HTMLElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const focusDoneRef = useRef<{ nonce: number; step: "heading" | "row" } | null>(null);
  const focusedConnectorId = useMemo(
    () => resolveFocusedConnectorId(connectors, focus?.connector ?? null),
    [connectors, focus?.connector],
  );

  useEffect(() => {
    const step = nextConnectorFocusStep(focusDoneRef.current, focus, focusedConnectorId);
    if (!focus || !step) return;
    // The row is found by comparing ids, never by putting the name into a selector.
    const row =
      step === "row"
        ? Array.from(sectionRef.current?.querySelectorAll<HTMLElement>("[data-connector-id]") ?? []).find(
            (candidate) => candidate.dataset.connectorId === focusedConnectorId,
          )
        : null;
    const target = row ?? headingRef.current;
    if (!target) return;
    focusDoneRef.current = { nonce: focus.nonce, step: row ? "row" : "heading" };
    target.scrollIntoView?.({ block: row ? "center" : "start" });
    target.focus();
  }, [focus, focusedConnectorId]);

  const installedNames = useMemo(
    () => new Set(connectors.map((c) => c.name)),
    [connectors],
  );
  const quickPresets = useMemo(
    () => MCP_CONNECTOR_PRESETS.filter((preset) => !installedNames.has(preset.name)).slice(0, 6),
    [installedNames],
  );

  const runAction = async (key: string, fn: () => void | Promise<void>) => {
    if (busyKey !== null) return;
    setBusyKey(key);
    setError(null);
    try {
      await fn();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Connector action failed.");
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <section ref={sectionRef} data-slot="settings-section" aria-label="Connectors">
      <div data-slot="settings-section-head">
        <h3 ref={headingRef} tabIndex={-1} data-slot="settings-heading">
          Connectors
          <span data-slot="settings-count">{connectors.length}</span>
        </h3>
        <Button
          tone="secondary"
          size="xs"
          type="button"
          disabled={busyKey !== null}
          data-settings-add-connector=""
          onClick={() => setDialogOpen(true)}
        >
          <PlusIcon className="size-3.5" aria-hidden="true" />
          <span>Add connector</span>
        </Button>
      </div>

      {error ? (
        <p role="alert" data-slot="settings-error">
          {error}
        </p>
      ) : null}

      {connectors.length > 0 ? (
        <ul data-slot="connector-rows" aria-label="Configured connectors">
          {connectors.map((connector) => (
            <li
              key={connector.connectorId}
              data-slot="connector-row"
              data-connector-id={connector.connectorId}
              tabIndex={-1}
            >
              <div data-slot="connector-row-top">
                <div data-slot="connector-main">
                  <div data-slot="connector-head">
                    <span data-slot="connector-label">{connector.label}</span>
                    <StatusPill tone={connector.transport === "https" ? "idle" : "needs-you"}>
                      {connector.transport === "https" ? "HTTPS" : "Local stdio"}
                    </StatusPill>
                    {connector.transport === "https" ? (
                      <StatusPill tone={connector.authenticated ? "working" : "needs-you"}>
                        {connector.authenticated ? "Signed in" : "Sign in required"}
                      </StatusPill>
                    ) : null}
                  </div>
                  <span data-slot="connector-meta">
                    {connector.transport === "https"
                      ? (connector.endpointUrl ?? connector.issuer ?? "")
                      : (connector.executablePath ?? "")}
                  </span>
                </div>

                <div data-slot="connector-actions">
                  {connector.transport === "https" ? (
                    connector.authenticated ? (
                      <Button
                        tone="quiet"
                        size="xs"
                        type="button"
                        disabled={busyKey !== null}
                        data-connector-revoke={connector.connectorId}
                        onClick={() =>
                          void runAction(`revoke:${connector.connectorId}`, () =>
                            onRevokeSignIn(connector.connectorId),
                          )
                        }
                      >
                        Revoke
                      </Button>
                    ) : (
                      <Button
                        tone="secondary"
                        size="xs"
                        type="button"
                        disabled={busyKey !== null}
                        data-connector-signin={connector.connectorId}
                        onClick={() =>
                          void runAction(`signin:${connector.connectorId}`, () =>
                            onStartSignIn(connector.connectorId),
                          )
                        }
                      >
                        <ExternalLinkIcon className="size-3" aria-hidden="true" />
                        <span>Sign in</span>
                      </Button>
                    )
                  ) : null}

                  <Switch
                    checked={connector.enabled}
                    disabled={busyKey !== null}
                    aria-label={`Enable ${connector.label}`}
                    data-connector-toggle={connector.connectorId}
                    onCheckedChange={(checked) =>
                      void runAction(`toggle:${connector.connectorId}`, () =>
                        onToggleConnector(connector.connectorId, checked),
                      )
                    }
                  />

                  <Button
                    tone="quiet"
                    size="xs"
                    type="button"
                    disabled={busyKey !== null}
                    aria-label={`Remove ${connector.label}`}
                    data-connector-remove={connector.connectorId}
                    onClick={() =>
                      void runAction(`remove:${connector.connectorId}`, () =>
                        onRemoveConnector(connector.connectorId),
                      )
                    }
                  >
                    <Trash2Icon className="size-3.5" aria-hidden="true" />
                  </Button>
                </div>
              </div>

              {connector.tools.length > 0 ? (
                <ul data-slot="connector-tools" aria-label={`${connector.label} tools`}>
                  {connector.tools.map((tool) => (
                    <li key={tool.toolName} data-slot="connector-tool-row">
                      <div data-slot="connector-tool-main">
                        <span data-slot="connector-tool-name">{tool.toolName}</span>
                        {tool.sensitiveEffect ? (
                          <StatusPill tone="needs-you">Approval required</StatusPill>
                        ) : null}
                      </div>
                      <div
                        className="app-seg"
                        role="group"
                        aria-label={`Permission for ${tool.toolName}`}
                      >
                        {(["denied", "ask", "allowed"] as const).map((grantMode) => (
                          <button
                            key={grantMode}
                            type="button"
                            disabled={busyKey !== null || (grantMode === "allowed" && tool.sensitiveEffect)}
                            aria-pressed={tool.grant === grantMode}
                            data-tool-grant={`${connector.connectorId}:${tool.toolName}:${grantMode}`}
                            onClick={() =>
                              void runAction(
                                `grant:${connector.connectorId}:${tool.toolName}:${grantMode}`,
                                () => onSetToolGrant(connector.connectorId, tool.toolName, grantMode),
                              )
                            }
                          >
                            {grantMode === "denied" ? "Off" : grantMode === "ask" ? "Ask" : "Allow"}
                          </button>
                        ))}
                      </div>
                    </li>
                  ))}
                </ul>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}

      {quickPresets.length > 0 ? (
        <div data-slot="connector-quick-presets" aria-label="Popular connectors">
          {quickPresets.map((preset) => (
            <Button
              key={preset.presetId}
              tone="secondary"
              size="xs"
              type="button"
              disabled={busyKey !== null}
              data-connector-quick-add={preset.presetId}
              onClick={() =>
                void runAction(`preset:${preset.presetId}`, () => onAddPreset(preset))
              }
            >
              <PlusIcon className="size-3" aria-hidden="true" />
              <span>{preset.label}</span>
            </Button>
          ))}
        </div>
      ) : null}

      <McpConnectorDialog
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        installedNames={installedNames}
        isLocalDesktopOwner={isLocalDesktopOwner}
        onAddPreset={onAddPreset}
        onAddCustom={onAddCustom}
      />
    </section>
  );
}
