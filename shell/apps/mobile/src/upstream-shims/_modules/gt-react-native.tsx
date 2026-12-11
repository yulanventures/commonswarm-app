/**
 * English-only stand-in for upstream `gt-react-native` translation runtime.
 * Mirrored mobile components call these for labels; CommonSwarm ships English strings locally
 * with zero hosted translation network calls.
 */
import type { ReactNode } from "react";

export type MessageVariables = Readonly<Record<string, unknown>>;
export type Msg = string;

export interface MessageOptions {
  readonly id?: string;
  readonly context?: string;
}

export interface PluralForms {
  readonly zero?: string;
  readonly one?: string;
  readonly two?: string;
  readonly few?: string;
  readonly many?: string;
  readonly other: string;
  readonly [exact: `=${number}`]: string | undefined;
}

export interface GTTranslator {
  (message: string | undefined, variables?: unknown): string;
  (strings: TemplateStringsArray, ...expressions: readonly unknown[]): string;
  (options: MessageOptions): GTTranslator;
}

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
    const value =
      expression && typeof expression === "object" && Object.getPrototypeOf(expression) === Object.prototype
        ? Object.values(expression)[0]
        : expression;
    out += `${value ?? ""}${strings[i + 1] ?? ""}`;
  }
  return out;
}

export function part(strings: TemplateStringsArray, ...expressions: readonly unknown[]): string {
  return interpolateTemplate(strings, expressions);
}

export function plural(countInput: number | Readonly<Record<string, number>>, forms: PluralForms): string {
  const count = typeof countInput === "number" ? countInput : (Object.values(countInput)[0] ?? 0);
  const exactKey = `=${count}` as const;
  if (Object.hasOwn(forms, exactKey) && forms[exactKey] !== undefined) {
    return formatMessage(forms[exactKey]!, { count });
  }
  if (count === 0 && forms.zero !== undefined) return formatMessage(forms.zero, { count });
  if (count === 1 && forms.one !== undefined) return formatMessage(forms.one, { count });
  if (count === 2 && forms.two !== undefined) return formatMessage(forms.two, { count });
  return formatMessage(forms.other, { count });
}

export function select(
  vars: Readonly<Record<string, string | number | boolean | null | undefined>>,
  forms: Readonly<Record<string, string>> & { readonly other: string },
): string {
  const raw = Object.values(vars)[0];
  const key = raw === null || raw === undefined ? "" : String(raw);
  return Object.hasOwn(forms, key) ? forms[key]! : forms.other;
}

export function n(value: number, options?: Intl.NumberFormatOptions): string {
  try {
    return new Intl.NumberFormat("en", options).format(value);
  } catch {
    return String(value);
  }
}

export function getLocale(): string {
  return "en";
}

export function useLocale(): string {
  return "en";
}

export function getNativeLocales(): readonly string[] {
  return ["en-US"];
}

export function initializeGT(_config?: unknown): void {}

const translate: GTTranslator = ((
  first: string | TemplateStringsArray | MessageOptions | undefined,
  ...rest: unknown[]
): string | GTTranslator => {
  if (first === undefined) return "";
  if (typeof first === "string") {
    return formatMessage(first, rest[0] as MessageVariables | undefined);
  }
  if (isTemplateStringsArray(first)) {
    return interpolateTemplate(first, rest);
  }
  return translate;
}) as GTTranslator;

export function getCurrentMessages(): GTTranslator {
  return translate;
}

export function mFallback(message: string, variables?: MessageVariables): string {
  return formatMessage(message, variables);
}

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

export function GTProvider({ children }: { readonly children?: ReactNode }) {
  return <>{children}</>;
}

export function T({ children }: { readonly children?: ReactNode; readonly id?: string; readonly context?: string }) {
  return <>{children}</>;
}

export function Var({ children }: { readonly children?: ReactNode; readonly name?: string }) {
  return <>{children}</>;
}

export function M({
  children,
  id,
}: {
  readonly children?: ReactNode;
  readonly id?: string;
  readonly variables?: MessageVariables;
}) {
  return <>{children ?? id ?? null}</>;
}

export function Plural({
  n: count,
  zero,
  one,
  two,
  few,
  many,
  other,
  children,
}: {
  readonly n: number;
  readonly zero?: ReactNode;
  readonly one?: ReactNode;
  readonly two?: ReactNode;
  readonly few?: ReactNode;
  readonly many?: ReactNode;
  readonly other?: ReactNode;
  readonly children?: ReactNode;
}) {
  if (count === 0 && zero !== undefined) return <>{zero}</>;
  if (count === 1 && one !== undefined) return <>{one}</>;
  if (count === 2 && two !== undefined) return <>{two}</>;
  return <>{other ?? few ?? many ?? children ?? null}</>;
}

export function Select({
  value,
  other,
  children,
  ...forms
}: {
  readonly value?: string | number | boolean | null;
  readonly other?: ReactNode;
  readonly children?: ReactNode;
  readonly [key: string]: ReactNode;
}) {
  const key = value === null || value === undefined ? "" : String(value);
  if (Object.hasOwn(forms, key) && forms[key] !== undefined) return <>{forms[key]}</>;
  return <>{other ?? children ?? null}</>;
}
