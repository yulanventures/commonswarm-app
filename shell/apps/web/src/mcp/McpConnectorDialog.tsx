import { useEffect, useState } from "react";
import {
  MCP_CONNECTOR_PRESETS,
  validateMcpConnectorDraft,
  type McpConnectorDraftInput,
  type McpConnectorPresetItem,
} from "../../../../packages/upstream-orchestration/src/index.ts";
import {
  Button,
  Dialog,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  Field,
} from "../kit/index.ts";

export interface McpConnectorDialogProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly installedNames: ReadonlySet<string>;
  readonly isLocalDesktopOwner: boolean;
  readonly onAddPreset: (preset: McpConnectorPresetItem) => void | Promise<void>;
  readonly onAddCustom: (draft: McpConnectorDraftInput) => void | Promise<void>;
}

type DialogMode = "directory" | "https" | "stdio";

export function McpConnectorDialog({
  open,
  onOpenChange,
  installedNames,
  isLocalDesktopOwner,
  onAddPreset,
  onAddCustom,
}: McpConnectorDialogProps) {
  const [mode, setMode] = useState<DialogMode>("directory");
  const [name, setName] = useState("");
  const [label, setLabel] = useState("");
  const [endpointUrl, setEndpointUrl] = useState("");
  const [issuer, setIssuer] = useState("");
  const [resource, setResource] = useState("");
  const [scopesText, setScopesText] = useState("");
  const [executablePath, setExecutablePath] = useState("");
  const [argvText, setArgvText] = useState("");
  const [cwd, setCwd] = useState("");
  const [localNativeConfirmed, setLocalNativeConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errors, setErrors] = useState<readonly string[]>([]);

  useEffect(() => {
    if (!open) return;
    setMode("directory");
    setName("");
    setLabel("");
    setEndpointUrl("");
    setIssuer("");
    setResource("");
    setScopesText("");
    setExecutablePath("");
    setArgvText("");
    setCwd("");
    setLocalNativeConfirmed(false);
    setSubmitting(false);
    setErrors([]);
  }, [open]);

  const handleInstallPreset = async (preset: McpConnectorPresetItem) => {
    if (submitting) return;
    setSubmitting(true);
    setErrors([]);
    try {
      await onAddPreset(preset);
      onOpenChange(false);
    } catch (err) {
      setErrors([err instanceof Error ? err.message : "Could not add connector."]);
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmitCustom = async () => {
    if (submitting) return;
    const draft: McpConnectorDraftInput =
      mode === "https"
        ? {
            transport: "https",
            name: name.trim(),
            label: label.trim() || name.trim(),
            endpointUrl: endpointUrl.trim(),
            issuer: (issuer.trim() || endpointUrl.trim()),
            resource: (resource.trim() || endpointUrl.trim()),
            scopesText: scopesText.trim(),
          }
        : {
            transport: "stdio",
            name: name.trim(),
            label: label.trim() || name.trim(),
            executablePath: executablePath.trim(),
            argvText: argvText.trim(),
            cwd: cwd.trim(),
            localNativeConfirmed,
          };

    const validation = validateMcpConnectorDraft(draft, { isLocalDesktopOwner });
    if (!validation.ok) {
      setErrors(validation.errors);
      return;
    }

    setSubmitting(true);
    setErrors([]);
    try {
      await onAddCustom(draft);
      onOpenChange(false);
    } catch (err) {
      setErrors([err instanceof Error ? err.message : "Could not save connector."]);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogPopup className="max-w-lg" data-mcp-connector-dialog="">
        <DialogHeader>
          <DialogTitle>Add connector</DialogTitle>
        </DialogHeader>

        <DialogPanel>
          <div className="app-seg" role="group" aria-label="Connector type" data-slot="mcp-dialog-tabs">
            <button
              type="button"
              aria-pressed={mode === "directory"}
              onClick={() => {
                setMode("directory");
                setErrors([]);
              }}
            >
              Directory
            </button>
            <button
              type="button"
              aria-pressed={mode === "https"}
              onClick={() => {
                setMode("https");
                setErrors([]);
              }}
            >
              Custom HTTPS
            </button>
            {isLocalDesktopOwner ? (
              <button
                type="button"
                aria-pressed={mode === "stdio"}
                onClick={() => {
                  setMode("stdio");
                  setErrors([]);
                }}
              >
                Local stdio
              </button>
            ) : null}
          </div>

          {errors.length > 0 ? (
            <div role="alert" data-slot="mcp-dialog-errors">
              {errors.map((err) => (
                <p key={err}>{err}</p>
              ))}
            </div>
          ) : null}

          {mode === "directory" ? (
            <ul data-slot="mcp-preset-list" aria-label="Connector directory">
              {MCP_CONNECTOR_PRESETS.map((preset) => {
                const alreadyAdded = installedNames.has(preset.name);
                return (
                  <li key={preset.presetId} data-slot="mcp-preset-row">
                    <div data-slot="mcp-preset-main">
                      <span data-slot="mcp-preset-label">{preset.label}</span>
                      <span data-slot="mcp-preset-url">{preset.endpointUrl}</span>
                    </div>
                    <Button
                      tone={alreadyAdded ? "quiet" : "secondary"}
                      size="xs"
                      type="button"
                      disabled={submitting || alreadyAdded}
                      data-mcp-preset-add={preset.presetId}
                      onClick={() => void handleInstallPreset(preset)}
                    >
                      {alreadyAdded ? "Added" : "Add"}
                    </Button>
                  </li>
                );
              })}
            </ul>
          ) : null}

          {mode === "https" ? (
            <div data-slot="mcp-dialog-form">
              <Field
                label="Name"
                id="mcp-https-name"
                value={name}
                placeholder="acme-docs"
                onChange={(event) => setName(event.target.value)}
              />
              <Field
                label="Display label"
                id="mcp-https-label"
                value={label}
                placeholder="Acme Docs"
                onChange={(event) => setLabel(event.target.value)}
              />
              <Field
                label="Endpoint URL"
                id="mcp-https-endpoint"
                value={endpointUrl}
                placeholder="https://mcp.example.com/mcp"
                onChange={(event) => setEndpointUrl(event.target.value)}
              />
              <Field
                label="OAuth issuer"
                id="mcp-https-issuer"
                value={issuer}
                placeholder="https://auth.example.com"
                onChange={(event) => setIssuer(event.target.value)}
              />
              <Field
                label="OAuth resource"
                id="mcp-https-resource"
                value={resource}
                placeholder="https://mcp.example.com/mcp"
                onChange={(event) => setResource(event.target.value)}
              />
              <Field
                label="Scopes"
                id="mcp-https-scopes"
                value={scopesText}
                placeholder="read write"
                onChange={(event) => setScopesText(event.target.value)}
              />
            </div>
          ) : null}

          {mode === "stdio" && isLocalDesktopOwner ? (
            <div data-slot="mcp-dialog-form">
              <Field
                label="Name"
                id="mcp-stdio-name"
                value={name}
                placeholder="local-db"
                onChange={(event) => setName(event.target.value)}
              />
              <Field
                label="Executable path"
                id="mcp-stdio-exec"
                value={executablePath}
                placeholder="/usr/local/bin/mcp-server"
                onChange={(event) => setExecutablePath(event.target.value)}
              />
              <Field
                label="Arguments (one per line)"
                id="mcp-stdio-argv"
                value={argvText}
                placeholder="--read-only"
                onChange={(event) => setArgvText(event.target.value)}
              />
              <Field
                label="Working directory"
                id="mcp-stdio-cwd"
                value={cwd}
                placeholder="/workspace/project"
                onChange={(event) => setCwd(event.target.value)}
              />
              <label data-slot="mcp-stdio-confirm">
                <input
                  type="checkbox"
                  checked={localNativeConfirmed}
                  data-mcp-stdio-confirm=""
                  onChange={(event) => setLocalNativeConfirmed(event.target.checked)}
                />
                <span>Confirm local host execution in OS sandbox</span>
              </label>
            </div>
          ) : null}
        </DialogPanel>

        <DialogFooter>
          <Button
            tone="secondary"
            size="sm"
            type="button"
            disabled={submitting}
            onClick={() => onOpenChange(false)}
          >
            Close
          </Button>
          {mode !== "directory" ? (
            <Button
              tone="primary"
              size="sm"
              type="button"
              disabled={submitting}
              data-mcp-dialog-submit=""
              onClick={() => void handleSubmitCustom()}
            >
              {submitting ? "Adding…" : "Add connector"}
            </Button>
          ) : null}
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
