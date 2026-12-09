/**
 * CommonSwarm stand-in for upstream `hooks/useCopyToClipboard.ts`.
 * Delegates writes to CommonSwarm's resilient web + Electron clipboard helper (`shell/clipboard.ts`).
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { copyTextToClipboard } from "../../shell/clipboard.ts";

export async function writeTextToClipboard(text: string): Promise<void> {
  const ok = await copyTextToClipboard(text);
  if (!ok) {
    throw new Error("Failed to copy text to the clipboard.");
  }
}

export async function readTextFromClipboard(): Promise<string> {
  if (typeof navigator === "undefined" || typeof navigator.clipboard?.readText !== "function") {
    throw new Error("Clipboard read API is unavailable.");
  }
  return navigator.clipboard.readText();
}

export interface CopyToClipboardOptions {
  readonly requireHtml?: boolean;
}

export async function writeRichClipboard(
  value: string,
  extraFlavors?: Readonly<Record<string, string>>,
  options?: CopyToClipboardOptions,
): Promise<void> {
  if (!value) return;
  const hasRichApi =
    Boolean(extraFlavors) &&
    typeof ClipboardItem !== "undefined" &&
    typeof navigator !== "undefined" &&
    typeof navigator.clipboard?.write === "function";

  if (hasRichApi && extraFlavors) {
    try {
      await navigator.clipboard.write([
        new ClipboardItem({
          "text/plain": new Blob([value], { type: "text/plain" }),
          ...Object.fromEntries(
            Object.entries(extraFlavors).map(([mime, content]) => [mime, new Blob([content], { type: mime })]),
          ),
        }),
      ]);
      return;
    } catch (cause) {
      if (options?.requireHtml) {
        throw cause instanceof Error ? cause : new Error(String(cause));
      }
    }
  } else if (options?.requireHtml) {
    throw new Error("Rich HTML clipboard write is unavailable.");
  }

  await writeTextToClipboard(value);
}

export function useCopyToClipboard<TContext = void>({
  timeout = 2000,
  onCopy,
  onError,
  extraFlavors: defaultExtraFlavors,
}: {
  readonly timeout?: number;
  readonly onCopy?: (ctx: TContext) => void;
  readonly onError?: (error: Error, ctx: TContext) => void;
  readonly extraFlavors?: Readonly<Record<string, string>>;
} = {}) {
  const [isCopied, setIsCopied] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) clearTimeout(timerRef.current);
    };
  }, []);

  const markCopied = useCallback(
    (ctx: TContext) => {
      setIsCopied(true);
      onCopy?.(ctx);
      if (timerRef.current !== null) clearTimeout(timerRef.current);
      if (timeout > 0) {
        timerRef.current = setTimeout(() => {
          timerRef.current = null;
          setIsCopied(false);
        }, timeout);
      }
    },
    [onCopy, timeout],
  );

  const copyToClipboard = useCallback(
    (
      value: string,
      ctx?: TContext,
      extraFlavors?: Readonly<Record<string, string>>,
      options?: CopyToClipboardOptions,
    ) => {
      if (!value) return;
      const flavors = extraFlavors ?? defaultExtraFlavors;
      void writeRichClipboard(value, flavors, options).then(
        () => markCopied(ctx as TContext),
        (cause: unknown) => {
          const error = cause instanceof Error ? cause : new Error(String(cause));
          onError?.(error, ctx as TContext);
        },
      );
    },
    [defaultExtraFlavors, markCopied, onError],
  );

  const copyPngToClipboard = useCallback(
    (renderPng: () => Promise<Blob>, ctx?: TContext) => {
      if (
        typeof ClipboardItem === "undefined" ||
        typeof navigator === "undefined" ||
        typeof navigator.clipboard?.write !== "function"
      ) {
        onError?.(new Error("Clipboard image write is unavailable."), ctx as TContext);
        return;
      }
      void renderPng()
        .then((blob) => navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]))
        .then(
          () => markCopied(ctx as TContext),
          (cause: unknown) => {
            const error = cause instanceof Error ? cause : new Error(String(cause));
            onError?.(error, ctx as TContext);
          },
        );
    },
    [markCopied, onError],
  );

  return { copyToClipboard, copyPngToClipboard, isCopied };
}
