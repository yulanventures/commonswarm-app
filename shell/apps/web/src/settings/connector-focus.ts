import type { McpConnectorView } from "../../../../packages/upstream-orchestration/src/index.ts";

/** Which part of Settings a link from elsewhere in the app lands on. */
export type SettingsFocusSection = "workspace" | "connectors";

/**
 * A request to show one connector in Settings. `connector` is its id, or its name as an MCP
 * failure wrote it; null asks for the Connectors section itself. A new `nonce` is a new request.
 */
export interface ConnectorFocusRequest {
  readonly connector: string | null;
  readonly nonce: number;
}

/** The configured connector a focus request names: by id, then name, then label. No case. */
export function resolveFocusedConnectorId(
  connectors: readonly Pick<McpConnectorView, "connectorId" | "name" | "label">[],
  connector: string | null,
): string | null {
  const wanted = connector?.trim().toLowerCase() ?? "";
  if (!wanted) return null;
  for (const key of ["connectorId", "name", "label"] as const) {
    const match = connectors.find((candidate) => candidate[key].trim().toLowerCase() === wanted);
    if (match) return match.connectorId;
  }
  return null;
}

/**
 * What a focus request still has to do, given what it already did. A request lands on its
 * connector's row once. Until that row exists it lands on the Connectors heading once, so a
 * list that arrives late still gets the row, and later edits to the list move nothing.
 */
export function nextConnectorFocusStep(
  done: { readonly nonce: number; readonly step: "heading" | "row" } | null,
  request: ConnectorFocusRequest | null,
  matchedConnectorId: string | null,
): "heading" | "row" | null {
  if (!request) return null;
  const already = done && done.nonce === request.nonce ? done.step : null;
  if (matchedConnectorId) return already === "row" ? null : "row";
  return already === null ? "heading" : null;
}
