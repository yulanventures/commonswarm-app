export interface StockEngineLease {
  readonly generation: number;
  readonly port: number;
  readonly token: string;
  readonly expiresAt: number;
  readonly readinessSecret: string;
  readonly engineEnvironmentId?: string;
}

export const STOCK_ENGINE_IDENTITY_DRIFT = "stock-engine-identity-drift";

export function isStockEngineEnvironmentId(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}

// Every session sharing this lease in the process observes the same revocation.
const revocations = new WeakMap<StockEngineLease, AbortController>();

function revocation(lease: StockEngineLease): AbortController {
  let controller = revocations.get(lease);
  if (!controller) {
    controller = new AbortController();
    revocations.set(lease, controller);
  }
  return controller;
}

export function stockEngineLeaseSignal(lease: StockEngineLease): AbortSignal {
  return revocation(lease).signal;
}

export function invalidateStockEngineLease(lease: StockEngineLease): void {
  revocation(lease).abort();
}
