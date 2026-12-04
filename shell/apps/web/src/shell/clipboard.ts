/**
 * Resilient clipboard write helper for web, PWA, and Electron desktop wrappers.
 *
 * `navigator.clipboard.writeText` rejects in environments whose permission handler does not
 * grant `clipboard-sanitized-write` (including the shipped Electron wrapper) or when a webview
 * loses focus. Falling back to a short-lived offscreen `<textarea>` + `document.execCommand("copy")`
 * inside the same user gesture keeps Copy buttons working everywhere while preserving the
 * caller's focus and selection.
 */

export interface ClipboardEnvironmentLike {
  readonly navigator?: {
    readonly clipboard?: {
      readonly writeText?: (text: string) => Promise<void>;
    };
  };
  readonly document?: {
    readonly body?: {
      appendChild(node: unknown): unknown;
      removeChild?(node: unknown): unknown;
    } | null;
    readonly activeElement?: unknown;
    createElement(tagName: string): unknown;
    execCommand?(commandId: string): boolean;
  };
  readonly window?: {
    getSelection?(): {
      readonly rangeCount: number;
      getRangeAt(index: number): unknown;
      removeAllRanges(): void;
      addRange(range: unknown): void;
    } | null;
  };
}

interface TextAreaLike {
  value: string;
  readOnly: boolean;
  style: Record<string, string>;
  setAttribute(name: string, value: string): void;
  focus(options?: { preventScroll?: boolean }): void;
  select(): void;
  setSelectionRange?(start: number, end: number): void;
  remove?(): void;
}

export async function copyTextToClipboard(
  text: string,
  env?: ClipboardEnvironmentLike,
): Promise<boolean> {
  const nav = env ? env.navigator : typeof navigator !== "undefined" ? navigator : undefined;
  const writeText = nav?.clipboard?.writeText;
  if (typeof writeText === "function") {
    try {
      await writeText.call(nav!.clipboard, text);
      return true;
    } catch {
      // Fall through to execCommand("copy") fallback.
    }
  }

  const doc = (env ? env.document : typeof document !== "undefined" ? document : undefined) as
    | ClipboardEnvironmentLike["document"]
    | undefined;
  const win = (env ? env.window : typeof window !== "undefined" ? window : undefined) as
    | ClipboardEnvironmentLike["window"]
    | undefined;
  if (!doc?.body || typeof doc.execCommand !== "function") {
    return false;
  }

  const previousActive = doc.activeElement as { focus?: (options?: { preventScroll?: boolean }) => void } | null;
  const selection = win?.getSelection?.() ?? null;
  const savedRanges: unknown[] = [];
  if (selection) {
    for (let i = 0; i < selection.rangeCount; i += 1) {
      savedRanges.push(selection.getRangeAt(i));
    }
  }

  const textarea = doc.createElement("textarea") as TextAreaLike;
  textarea.value = text;
  textarea.readOnly = true;
  textarea.setAttribute("aria-hidden", "true");
  textarea.style.position = "fixed";
  textarea.style.top = "0";
  textarea.style.left = "-9999px";
  textarea.style.opacity = "0";
  textarea.style.pointerEvents = "none";

  doc.body.appendChild(textarea);
  try {
    textarea.focus({ preventScroll: true });
    textarea.select();
    textarea.setSelectionRange?.(0, text.length);
    return doc.execCommand("copy") === true;
  } catch {
    return false;
  } finally {
    if (typeof textarea.remove === "function") {
      textarea.remove();
    } else if (typeof doc.body.removeChild === "function") {
      doc.body.removeChild(textarea);
    }
    if (selection) {
      selection.removeAllRanges();
      for (const range of savedRanges) {
        selection.addRange(range);
      }
    }
    if (previousActive && typeof previousActive.focus === "function") {
      try {
        previousActive.focus({ preventScroll: true });
      } catch {
        // Ignore focus restoration errors if the previous element detached.
      }
    }
  }
}
