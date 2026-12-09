import type { ProviderAuthResponse } from "@stock/contracts";

export default function ProviderAuthTerminal({ output }: {
  readonly output: string;
  readonly outputOffset?: number | undefined;
  readonly onResponse: (response: Extract<ProviderAuthResponse, { type: "terminal" }>) => void;
}) {
  return <pre className="overflow-auto whitespace-pre-wrap" aria-label="Terminal output">{output}</pre>;
}
