/**
 * Renderer-side bounded sanitized debug log ring buffer and clipboard exporter.
 *
 * Combines main-process `DesktopHost` diagnostic entries (when running inside Desktop)
 * with renderer failures into a single sanitized text block. Never captures message
 * bodies, attachment contents/names, tokens, cookies, emails, or local user paths.
 */
import {
  DiagnosticLogBuffer,
  formatDiagnosticLogText,
  type DesktopDebugLogSnapshot,
  type DiagnosticCategory,
  type DiagnosticLogEntry,
  type RecordDiagnosticInput,
} from "../../../../packages/contracts/src/index.ts";

export const rendererDebugLog = new DiagnosticLogBuffer({
  source: "renderer",
  capacity: 100,
});

export function recordRendererDiagnostic(input: RecordDiagnosticInput): DiagnosticLogEntry {
  return rendererDebugLog.record(input);
}

export function recordRendererError(
  category: DiagnosticCategory,
  action: string,
  error: unknown,
  level: "warn" | "error" = "error",
): DiagnosticLogEntry {
  const rawCode =
    error && typeof error === "object" && "code" in error && typeof (error as { code?: unknown }).code === "string"
      ? (error as { code: string }).code
      : error instanceof Error && error.name === "CloudRequestTimeoutError"
        ? "request_timeout"
        : error instanceof Error && error.name === "CloudAuthExpiredError"
          ? "auth_expired"
          : error instanceof TypeError
            ? "network_error"
            : undefined;
  const rawStatus =
    error && typeof error === "object" && "status" in error
      ? (error as { status?: unknown }).status
      : undefined;
  const status =
    typeof rawStatus === "number" && Number.isSafeInteger(rawStatus) && rawStatus >= 100 && rawStatus <= 599
      ? rawStatus
      : undefined;
  return rendererDebugLog.record({
    level,
    category,
    action,
    code: rawCode,
    status,
  });
}

interface DebugLogBridgeLike {
  getDebugLog?: () => Promise<
    | { readonly ok: true; readonly data: DesktopDebugLogSnapshot }
    | { readonly ok: false; readonly error: { readonly code: string; readonly message: string } }
  >;
  onCopyDebugLogRequested?: (
    listener: (event: { readonly source: string; readonly requestedAt: string }) => void,
  ) => () => void;
}

function getDesktopDebugLogBridge(win: unknown = typeof window !== "undefined" ? window : undefined): DebugLogBridgeLike | null {
  if (!win || typeof win !== "object") return null;
  const candidate = (win as { commonswarmDesktop?: unknown }).commonswarmDesktop;
  if (!candidate || typeof candidate !== "object") return null;
  return candidate as DebugLogBridgeLike;
}

export function subscribeDesktopCopyDebugLogMenu(
  onRequested: () => void,
  win: unknown = typeof window !== "undefined" ? window : undefined,
): () => void {
  const bridge = getDesktopDebugLogBridge(win);
  if (!bridge || typeof bridge.onCopyDebugLogRequested !== "function") {
    return () => {};
  }
  return bridge.onCopyDebugLogRequested(() => {
    onRequested();
  });
}

export async function exportSanitizedDebugLogText(options?: {
  readonly appVersion?: string | null;
  readonly desktopBridge?: DebugLogBridgeLike | null;
  readonly generatedAt?: string;
}): Promise<{ readonly text: string; readonly eventCount: number }> {
  const bridge =
    options?.desktopBridge !== undefined ? options.desktopBridge : getDesktopDebugLogBridge();
  let desktopSnapshot: DesktopDebugLogSnapshot | null = null;
  if (bridge && typeof bridge.getDebugLog === "function") {
    try {
      const res = await Promise.race([
        bridge.getDebugLog(),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 2_000)),
      ]);
      if (res && res.ok && res.data && Array.isArray(res.data.entries)) {
        desktopSnapshot = res.data;
      }
    } catch {
      // Fall back cleanly to renderer-only entries if IPC is temporarily unavailable.
    }
  }

  const rendererEntries = rendererDebugLog.snapshot();
  const combined: DiagnosticLogEntry[] = [
    ...(desktopSnapshot ? desktopSnapshot.entries : []),
    ...rendererEntries,
  ];
  const text = formatDiagnosticLogText({
    runtime: desktopSnapshot ? "desktop" : "web",
    appVersion: desktopSnapshot?.appVersion ?? options?.appVersion ?? "web",
    platform: desktopSnapshot?.platform ?? null,
    arch: desktopSnapshot?.arch ?? null,
    generatedAt: options?.generatedAt,
    entries: combined,
  });
  return { text, eventCount: Math.min(combined.length, 100) };
}

async function writeTextToClipboard(text: string): Promise<boolean> {
  if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback in restricted contexts.
    }
  }
  if (typeof document !== "undefined" && document.body) {
    try {
      const area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.top = "-9999px";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.focus();
      area.select();
      const copied = typeof document.execCommand === "function" && document.execCommand("copy");
      document.body.removeChild(area);
      return copied;
    } catch {
      return false;
    }
  }
  return false;
}

export async function copySanitizedDebugLog(options?: {
  readonly appVersion?: string | null;
  readonly desktopBridge?: DebugLogBridgeLike | null;
  readonly writeClipboard?: (text: string) => Promise<boolean> | boolean;
}): Promise<{ readonly copied: boolean; readonly text: string; readonly eventCount: number }> {
  const { text, eventCount } = await exportSanitizedDebugLogText({
    appVersion: options?.appVersion,
    desktopBridge: options?.desktopBridge,
  });
  const writer = options?.writeClipboard ?? writeTextToClipboard;
  const copied = Boolean(await writer(text));
  return { copied, text, eventCount };
}
