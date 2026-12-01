/**
 * English-only stand-in for the upstream translation runtime.
 * Mirrored components call these for labels; CommonSwarm ships the source strings as written.
 */
import type { ReactNode } from "react";

export type MessageVariables = Readonly<Record<string, unknown>>;

/** Fill `{name}` placeholders. Keys starting with `$` are translator hints, not variables. */
export function formatMessage(message: string, variables: MessageVariables = {}): string {
  return message.replace(/\{(\w+)\}/g, (match, name: string) =>
    !name.startsWith("$") && Object.hasOwn(variables, name) ? String(variables[name]) : match,
  );
}

export function useGT(): (message: string, variables?: MessageVariables) => string {
  return formatMessage;
}

export function useMessages(): (message: string, variables?: MessageVariables) => string {
  return formatMessage;
}

export function msg(message: string, variables?: MessageVariables): string {
  return formatMessage(message, variables);
}

export function T({ children }: { readonly children?: ReactNode; readonly id?: string; readonly context?: string }) {
  return <>{children}</>;
}
