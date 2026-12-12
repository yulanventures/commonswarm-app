import { stockPreviewFileName, type PreviewHandles, type PreviewSource } from "./stock-preview.js";
import { STOCK_PREVIEW_MAX_FRAME_BYTES, STOCK_PREVIEW_MAX_EVENT_BYTES, STOCK_PREVIEW_TAB_ID } from "./stock-preview-wire.js";

const ENGINE_ID = /^[A-Za-z0-9_.:-]{1,256}$/;
const finite = (value: unknown, limit = 1_000_000): value is number =>
  typeof value === "number" && Number.isFinite(value) && Math.abs(value) <= limit;
const int = (value: unknown, min: number, max: number): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= min && value <= max;
const text = (value: unknown, max: number): value is string => typeof value === "string" && value.length <= max;
const controller = (value: unknown) =>
  value === "agent" || value === "you" || value === "another-viewer" || value === "unclaimed";

export function stockPreviewEngineEvent(raw: unknown, handles: PreviewHandles, source: PreviewSource): string | null {
  if (typeof raw !== "string" || Buffer.byteLength(raw) > STOCK_PREVIEW_MAX_EVENT_BYTES) return null;
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const event = value as Record<string, unknown>;
  switch (event.type) {
    case "viewport":
      return int(event.width, 0, 100_000) && int(event.height, 0, 100_000)
        ? JSON.stringify({ type: "viewport", width: event.width, height: event.height }) : null;
    case "control": {
      return typeof event.canOperate === "boolean" && controller(event.controller) &&
        int(event.generation, 0, Number.MAX_SAFE_INTEGER)
        ? JSON.stringify({
          type: "control", canOperate: event.canOperate, controller: event.controller, generation: event.generation, dialog: null,
        })
        : null;
    }
    case "probe":
      return finite(event.x) && finite(event.y) && typeof event.editable === "boolean"
        ? JSON.stringify({ type: "probe", x: event.x, y: event.y, editable: event.editable }) : null;
    case "pointer":
      return (event.phase === "move" || event.phase === "click") && finite(event.x) && finite(event.y) &&
        int(event.sequence, 0, Number.MAX_SAFE_INTEGER)
        ? JSON.stringify({ type: "pointer", phase: event.phase, x: event.x, y: event.y, sequence: event.sequence })
        : null;
    case "popup": {
      if (typeof event.tabId !== "string" || !STOCK_PREVIEW_TAB_ID.test(event.tabId)) return null;
      const handle = handles.mint(source, "popup", event.tabId);
      return handle ? JSON.stringify({ type: "popup", tabId: handle }) : null;
    }
    case "download": {
      if (typeof event.id !== "string" || !ENGINE_ID.test(event.id) || !text(event.fileName, 1_024) ||
          !int(event.sizeBytes, 0, Number.MAX_SAFE_INTEGER)) return null;
      const fileName = stockPreviewFileName(event.fileName);
      const handle = handles.mint(source, "download", event.id, fileName);
      return handle ? JSON.stringify({ type: "download", id: handle, fileName, sizeBytes: event.sizeBytes }) : null;
    }
    case "fileChooser": {
      if (typeof event.id !== "string" || !ENGINE_ID.test(event.id) || typeof event.multiple !== "boolean" ||
          !text(event.accept, 512)) return null;
      handles.withdraw(source, "chooser");
      const handle = handles.mint(source, "chooser", event.id);
      return handle ? JSON.stringify({ type: "fileChooser", id: handle, multiple: event.multiple, accept: event.accept }) : null;
    }
    case "fileChooserClosed": {
      const handle = typeof event.id === "string" ? handles.withdraw(source, "chooser", event.id) : null;
      return handle ? JSON.stringify({ type: "fileChooserClosed", id: handle }) : null;
    }
    case "unavailable":
      return JSON.stringify({ type: "unavailable", message: "Preview is unavailable." });
    default: return null;
  }
}

export function isStockPreviewFrame(bytes: Uint8Array) {
  return bytes.byteLength <= STOCK_PREVIEW_MAX_FRAME_BYTES && bytes[0] === 0xff && bytes[1] === 0xd8;
}
