/**
 * English-only stand-in for the upstream translation runtime.
 * Mirrored components call these for labels; CommonSwarm ships the source strings as written.
 */
import type { ReactNode } from "react";

export type MessageVariables = Readonly<Record<string, unknown>>;

export interface MessageOptions {
  readonly id?: string;
  readonly context?: string;
}

export interface GTTranslator {
  (message: string, variables?: MessageVariables): string;
  (strings: TemplateStringsArray, ...expressions: readonly unknown[]): string;
  (options: MessageOptions): GTTranslator;
}

/** Fill `{name}` placeholders. Keys starting with `$` are translator hints, not variables. */
export function formatMessage(message: string, variables: MessageVariables = {}): string {
  return message.replace(/\{(\w+)\}/g, (match, name: string) =>
    !name.startsWith("$") && Object.hasOwn(variables, name) ? String(variables[name]) : match,
  );
}

function isTemplateStringsArray(value: unknown): value is TemplateStringsArray {
  return Array.isArray(value) && Object.hasOwn(value, "raw");
}

function interpolateTemplate(strings: TemplateStringsArray, expressions: readonly unknown[]): string {
  let out = strings[0] ?? "";
  for (let i = 0; i < expressions.length; i += 1) {
    const expression = expressions[i];
    const value = expression && typeof expression === "object" && Object.getPrototypeOf(expression) === Object.prototype
      ? Object.values(expression)[0] : expression;
    out += `${value ?? ""}${strings[i + 1] ?? ""}`;
  }
  return out;
}

const translate: GTTranslator = ((
  first: string | TemplateStringsArray | MessageOptions,
  ...rest: unknown[]
): string | GTTranslator => {
  if (typeof first === "string") {
    return formatMessage(first, rest[0] as MessageVariables | undefined);
  }
  if (isTemplateStringsArray(first)) {
    return interpolateTemplate(first, rest);
  }
  return translate;
}) as GTTranslator;

export function useGT(): GTTranslator {
  return translate;
}

export function useMessages(): GTTranslator {
  return translate;
}

export function msg(message: string, variables?: MessageVariables): string;
export function msg(strings: TemplateStringsArray, ...expressions: readonly unknown[]): string;
export function msg(options: MessageOptions): GTTranslator;
export function msg(
  first: string | TemplateStringsArray | MessageOptions,
  ...rest: unknown[]
): string | GTTranslator {
  return (translate as (...args: unknown[]) => string | GTTranslator)(first, ...rest);
}

export function T({ children }: { readonly children?: ReactNode; readonly id?: string; readonly context?: string }) {
  return <>{children}</>;
}
