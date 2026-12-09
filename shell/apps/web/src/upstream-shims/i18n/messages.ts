/** CommonSwarm stand-in for the upstream out-of-React message resolver. English only. */
import { formatMessage, type MessageVariables, type Msg } from "gt-react";

export type MessageResolver = (message: string | undefined, variables?: unknown) => string;

export type Unresolved<T> = {
  readonly [K in keyof T]: string extends T[K] ? string | Msg : T[K];
};

export const m: MessageResolver = (message, variables) =>
  formatMessage(message ?? "", (variables && typeof variables === "object" ? (variables as MessageVariables) : undefined));

export function getActiveLocale(): string {
  return "en";
}

export function setActiveLocale(_locale: string): void {}
