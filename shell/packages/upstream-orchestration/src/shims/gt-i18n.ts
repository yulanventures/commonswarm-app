/**
 * Minimal pure-TypeScript English passthrough shim for `gt-i18n` inside
 * `@commonswarm/upstream-orchestration`. Keeps mirrored upstream presentation
 * modules zero-network and identically runnable across Web, Desktop, Node, and Mobile.
 */

export type Msg = string;
export type M = (input: string | Msg | undefined, _options?: unknown) => string;

export function isMsg(value: unknown): value is Msg {
  return typeof value === "string";
}

function formatValue(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "object" && !Array.isArray(value)) {
    const entries = Object.values(value as Record<string, unknown>);
    if (entries.length === 1) {
      return formatValue(entries[0]);
    }
  }
  return String(value);
}

function interpolate(strings: TemplateStringsArray, values: readonly unknown[]): string {
  let out = strings[0] ?? "";
  for (let i = 0; i < values.length; i += 1) {
    out += formatValue(values[i]) + (strings[i + 1] ?? "");
  }
  return out;
}

export function part(strings: TemplateStringsArray, ...values: readonly unknown[]): string {
  return interpolate(strings, values);
}

export function msg(
  options: Readonly<{ readonly context?: string; readonly [key: string]: unknown }>,
): (strings: TemplateStringsArray, ...values: readonly unknown[]) => Msg;
export function msg(strings: TemplateStringsArray, ...values: readonly unknown[]): Msg;
export function msg(strings: string): Msg;
export function msg(
  first: TemplateStringsArray | string | Readonly<Record<string, unknown>>,
  ...values: readonly unknown[]
): Msg | ((strings: TemplateStringsArray, ...rest: readonly unknown[]) => Msg) {
  if (typeof first === "string") return first;
  if (Array.isArray(first) && "raw" in first) {
    return interpolate(first as TemplateStringsArray, values);
  }
  return (strings: TemplateStringsArray, ...rest: readonly unknown[]) => interpolate(strings, rest);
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

export function plural(vars: Readonly<Record<string, number>>, forms: PluralForms): string {
  const count = Object.values(vars)[0] ?? 0;
  const exactKey = `=${count}` as const;
  if (Object.hasOwn(forms, exactKey) && forms[exactKey] !== undefined) {
    return forms[exactKey]!;
  }
  if (count === 0 && forms.zero !== undefined) return forms.zero;
  if (count === 1 && forms.one !== undefined) return forms.one;
  if (count === 2 && forms.two !== undefined) return forms.two;
  return forms.other;
}

export function select(
  vars: Readonly<Record<string, string | number | boolean | null | undefined>>,
  forms: Readonly<Record<string, string>> & { readonly other: string },
): string {
  const raw = Object.values(vars)[0];
  const key = raw === null || raw === undefined ? "" : String(raw);
  if (Object.hasOwn(forms, key)) {
    const matched = forms[key];
    if (matched !== undefined) return matched;
  }
  return forms.other;
}

export const mFallback: M = (input) => input ?? "";
