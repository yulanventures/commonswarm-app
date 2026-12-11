/**
 * The native context menu the app's rows ask for (navigation rows, host rows, the engine's own
 * lists).
 *
 * The renderer names the items; the main process draws them as a system menu and answers with
 * the id that was picked, or null. Nothing here acts on a pick: the renderer that asked decides
 * what its own item means. The request is still untrusted input, so it is read strictly and
 * bounded before any of it reaches the system.
 */
import { DesktopIpcSecurityError } from "./ipc-guard.ts";

export interface DesktopContextMenuItem {
  readonly id: string;
  readonly label: string;
  readonly detail?: string;
  readonly destructive?: boolean;
  readonly disabled?: boolean;
  /** A label that heads a group and cannot be picked. */
  readonly header?: boolean;
  readonly separatorBefore?: boolean;
  readonly checked?: boolean;
  readonly children?: readonly DesktopContextMenuItem[];
}

export interface DesktopContextMenuRequest {
  readonly items: readonly DesktopContextMenuItem[];
  /** Where to open it, in page coordinates. Null opens it at the pointer. */
  readonly position: { readonly x: number; readonly y: number } | null;
  readonly source: "mouse" | "keyboard" | null;
}

export const CONTEXT_MENU_LIMITS = Object.freeze({ items: 200, depth: 3, text: 300, id: 300 });

const ITEM_KEYS = new Set([
  "id", "label", "detail", "destructive", "disabled", "header", "icon", "iconImage", "separatorBefore", "checked", "children",
]);
const FLAGS = ["destructive", "disabled", "header", "separatorBefore", "checked"] as const;

function invalid(): never {
  throw new DesktopIpcSecurityError("invalid_payload", "Invalid context menu.");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
}

function text(value: unknown, max: number): string {
  // Control characters have no place in a menu, and a newline would forge a second line.
  if (typeof value !== "string" || value.length === 0 || value.length > max || /[\u0000-\u001f\u007f]/.test(value)) invalid();
  return value as string;
}

function parseItems(raw: unknown, depth: number, budget: { left: number }): DesktopContextMenuItem[] {
  if (!Array.isArray(raw) || depth > CONTEXT_MENU_LIMITS.depth) invalid();
  const list = raw as unknown[];
  if (list.length > budget.left) invalid();
  const parsed: DesktopContextMenuItem[] = [];
  for (let i = 0; i < list.length; i += 1) {
    if (!Object.hasOwn(list, i)) invalid();
    if ((budget.left -= 1) < 0) invalid();
    const entry = list[i];
    if (!isRecord(entry)) invalid();
    const record = entry as Record<string, unknown>;
    for (const key of Object.keys(record)) if (!ITEM_KEYS.has(key)) invalid();
    const item: {
      id: string;
      label: string;
      detail?: string;
      destructive?: boolean;
      disabled?: boolean;
      header?: boolean;
      separatorBefore?: boolean;
      checked?: boolean;
      children?: readonly DesktopContextMenuItem[];
    } = { id: text(record.id, CONTEXT_MENU_LIMITS.id), label: text(record.label, CONTEXT_MENU_LIMITS.text) };
    if (record.detail !== undefined) item.detail = text(record.detail, CONTEXT_MENU_LIMITS.text);
    for (const flag of FLAGS) {
      const value = record[flag];
      if (value === undefined) continue;
      if (typeof value !== "boolean") invalid();
      item[flag] = value as boolean;
    }
    // Pictures are not drawn here; a request that carries one is still a valid request, bounded strictly.
    for (const [key, maxLen] of [["icon", 256], ["iconImage", 65_536]] as const) {
      const rawIcon = record[key];
      if (rawIcon !== undefined && (typeof rawIcon !== "string" || rawIcon.length > maxLen || /[\u0000-\u001f\u007f]/.test(rawIcon))) {
        invalid();
      }
    }
    if (record.children !== undefined) {
      const children = parseItems(record.children, depth + 1, budget);
      if (children.length > 0) item.children = children;
    }
    parsed.push(item);
  }
  return parsed;
}

/** Read a renderer's request strictly. Throws `invalid_payload` on anything it does not know. */
export function parseContextMenuRequest(raw: unknown): DesktopContextMenuRequest {
  if (!isRecord(raw)) invalid();
  const record = raw as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (key !== "items" && key !== "position" && key !== "source") invalid();
  }
  const items = parseItems(record.items, 1, { left: CONTEXT_MENU_LIMITS.items });
  let position: DesktopContextMenuRequest["position"] = null;
  if (record.position !== undefined && record.position !== null) {
    const place = record.position;
    if (!isRecord(place) || Object.keys(place).some((key) => key !== "x" && key !== "y")) invalid();
    const { x, y } = place as { x?: unknown; y?: unknown };
    if (typeof x !== "number" || typeof y !== "number") invalid();
    // A place off the page opens the menu at the pointer instead.
    if (Number.isFinite(x) && Number.isFinite(y) && (x as number) >= 0 && (y as number) >= 0) {
      position = { x: x as number, y: y as number };
    }
  }
  const source = record.source;
  if (source !== undefined && source !== null && source !== "mouse" && source !== "keyboard") invalid();
  return { items, position, source: (source as "mouse" | "keyboard" | null | undefined) ?? null };
}

export interface ContextMenuTemplateItem {
  readonly type?: "separator" | "checkbox";
  readonly label?: string;
  readonly sublabel?: string;
  readonly enabled?: boolean;
  readonly checked?: boolean;
  readonly submenu?: readonly ContextMenuTemplateItem[];
  readonly click?: () => void;
}

/**
 * The system menu for a request. A destructive item is set apart by a separator when the
 * request did not already start a group there, as the engine's own menus do.
 */
export function buildContextMenuTemplate(
  items: readonly DesktopContextMenuItem[],
  pick: (id: string) => void,
): ContextMenuTemplateItem[] {
  const template: ContextMenuTemplateItem[] = [];
  let destructiveSeparated = false;
  let explicitGroup = false;
  const separate = () => {
    if (template.length === 0 || template.at(-1)?.type === "separator") return;
    template.push({ type: "separator" });
  };
  for (const item of items) {
    if (item.separatorBefore) {
      separate();
      explicitGroup = true;
    }
    if (item.destructive && !destructiveSeparated && !explicitGroup && template.length > 0) {
      separate();
      destructiveSeparated = true;
    }
    const children = item.children ?? [];
    template.push({
      // The system reads a single & as a mnemonic marker and drops it.
      label: item.label.replaceAll("&", "&&"),
      enabled: !item.disabled && !item.header,
      ...(item.detail ? { sublabel: item.detail } : {}),
      ...(typeof item.checked === "boolean" ? { type: "checkbox" as const, checked: item.checked } : {}),
      ...(children.length > 0
        ? { submenu: buildContextMenuTemplate(children, pick) }
        : item.header
          ? {}
          : { click: () => pick(item.id) }),
    });
  }
  return template;
}

export interface ContextMenuPort {
  buildFromTemplate(template: readonly ContextMenuTemplateItem[]): unknown;
}

interface PopupMenu {
  popup(options: {
    readonly window?: unknown;
    readonly x?: number;
    readonly y?: number;
    readonly sourceType?: "mouse" | "keyboard";
    readonly callback: () => void;
  }): void;
}

/**
 * Open the menu on a window and resolve with the picked id, or null when it closes on nothing.
 * `zoomFactor` turns page coordinates into the window points the system wants.
 */
export function showDesktopContextMenu(
  menu: ContextMenuPort,
  request: DesktopContextMenuRequest,
  target: { readonly window: unknown; readonly zoomFactor: number },
): Promise<string | null> {
  if (request.items.length === 0) return Promise.resolve(null);
  return new Promise((resolve) => {
    let settled = false;
    const settle = (id: string | null) => {
      if (settled) return;
      settled = true;
      resolve(id);
    };
    const built = menu.buildFromTemplate(buildContextMenuTemplate(request.items, settle)) as PopupMenu;
    const zoom = Number.isFinite(target.zoomFactor) && target.zoomFactor > 0 ? target.zoomFactor : 1;
    built.popup({
      window: target.window,
      ...(request.position
        ? { x: Math.floor(request.position.x * zoom), y: Math.floor(request.position.y * zoom) }
        : {}),
      ...(request.source ? { sourceType: request.source } : {}),
      callback: () => settle(null),
    });
  });
}
