/** CommonSwarm stand-in for the upstream out-of-React message resolver. English only. */
import { formatMessage, type MessageVariables } from "gt-react";

export type MessageResolver = (message: string, variables?: MessageVariables) => string;

export const m: MessageResolver = (message, variables) => formatMessage(message, variables);

export function getActiveLocale(): string {
  return "en";
}
