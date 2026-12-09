import { Button } from "../../kit/index.ts";
import {
  boundThreadFailureLabel,
  formatBoundThreadDiagnostic,
  type BoundThreadFailure,
} from "./bound-thread-failure.ts";

/** One allowlisted line, one next step, and an opaque diagnostic for support. */
export function BoundThreadFailureNotice({
  failure,
  onReconnect,
  onPair,
}: {
  readonly failure: BoundThreadFailure | null;
  readonly onReconnect: () => void;
  readonly onPair?: (() => void) | null;
}) {
  const action = failure?.action === "pair" && !onPair ? "reconnect" : failure?.action ?? "reconnect";
  return (
    <p
      role="alert"
      data-slot="bound-thread-failure"
      data-bound-thread-failure={failure?.code ?? "unavailable"}
      data-bound-thread-stage={failure?.stage ?? "connect"}
    >
      {boundThreadFailureLabel(failure)}{" "}
      <Button
        tone="secondary"
        size="xs"
        type="button"
        data-bound-thread-action={action}
        onClick={action === "pair" ? () => onPair?.() : onReconnect}
      >
        {action === "pair" ? "Pair" : action === "refresh" ? "Refresh" : "Reconnect"}
      </Button>
      {failure ? (
        <span data-slot="bound-thread-diagnostic" data-bound-thread-ref={failure.correlationId}>
          {formatBoundThreadDiagnostic(failure)}
        </span>
      ) : null}
    </p>
  );
}
