import * as Schema from "effect/Schema";
import { mFallback, type M, type Msg } from "../../../shims/gt-i18n.ts";

export type Marked = string | Msg;
export const Marked = Schema.String;
export const isMarked = Schema.is(Marked);

export type MarkedText = ReadonlyArray<Marked>;
export const MarkedText = Schema.Array(Schema.String);

export function resolveMarkedText(text: MarkedText, resolve: M = mFallback): string {
  return text.map((sentence) => resolve(sentence)).join(" ");
}

export function markedTextEnglish(text: MarkedText): string {
  return resolveMarkedText(text);
}

export function translatableError(
  ...text: MarkedText
): Error & { readonly i18nMessage: MarkedText } {
  return Object.assign(new Error(markedTextEnglish(text)), { i18nMessage: text });
}
