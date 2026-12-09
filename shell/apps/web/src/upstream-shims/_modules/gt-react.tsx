/**
 * English-only stand-in for the upstream translation runtime.
 * Mirrored components call these for labels; CommonSwarm ships the source strings as written.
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

export function part(strings: TemplateStringsArray, ...expressions: readonly unknown[]): string {
  return interpolateTemplate(strings, expressions);
}

export function plural(countInput: number | Readonly<Record<string, number>>, forms: PluralForms): string {
  const count = typeof countInput === "number" ? countInput : (Object.values(countInput)[0] ?? 0);
  const exactKey = `=${count}` as const;
  if (Object.hasOwn(forms, exactKey) && forms[exactKey] !== undefined) return formatMessage(forms[exactKey]!, { count });
  if (count === 0 && forms.zero !== undefined) return formatMessage(forms.zero, { count });
  if (count === 1 && forms.one !== undefined) return formatMessage(forms.one, { count });
  if (count === 2 && forms.two !== undefined) return forms.two;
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

export function useLocale(): string {
  return "en";
}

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

export function Var({ children }: { readonly children?: ReactNode; readonly name?: string }) {
  return <>{children}</>;
}

export function onCurrentMessagesChange(_callback: () => void): () => void { return () => {}; }
export const mFallback = translate;
export type M = GTTranslator;

export const n = "{count}";

export function ordinal(value: number | Readonly<Record<string, number>>, forms: PluralForms): string {
  const count = typeof value === "number" ? value : (Object.values(value)[0] ?? 0);
  const category = new Intl.PluralRules("en", { type: "ordinal" }).select(count);
  return formatMessage(forms[category] ?? forms.other, { count });
}

export function Select({ children, value, ...forms }: { children?: ReactNode; value: string } & Record<string, ReactNode>) {
  return <>{Object.hasOwn(forms, value) ? forms[value] : children}</>;
}
