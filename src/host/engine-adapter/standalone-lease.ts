import { stockEngineLeaseSignal, type StockEngineLease } from "../broker/stock-engine-lease.js";
import { requestStockEngine } from "../broker/stock-engine-transport.js";
import {
  LoopbackWsEffectRpcTransport, EngineAdapterError, type EngineSubscriptionHandlers, type EngineTransport,
} from "./client.js";
import type { EngineScope } from "./types.js";
import { verifyReadinessAndExchangeOnSingleConnection } from "./embedded-launcher.js";

const HEALTH_INTERVAL_MS = 5_000;

export interface EngineBootstrapSecrets {
  readonly readinessSecret: string;
  readonly bootstrapSecret: string;
}

export function parseEngineBootstrapSecrets(contents: string): EngineBootstrapSecrets | null {
  if (!contents.startsWith("{")) return null;
  try {
    const value = JSON.parse(contents);
    if (value?.version === 1 && Object.keys(value).length === 3 &&
        /^[0-9a-f]{64}$/.test(value.readinessSecret) && /^[0-9a-f]{64}$/.test(value.bootstrapSecret) &&
        value.readinessSecret !== value.bootstrapSecret) {
      return { readinessSecret: value.readinessSecret, bootstrapSecret: value.bootstrapSecret };
    }
  } catch {
    // Avoid disclosing the contents of the private bootstrap file.
  }
  throw new Error("Invalid engine bootstrap file.");
}

export class StandaloneEngineSession implements EngineTransport {
  private current: {
    readonly lease: StockEngineLease;
    readonly transport: LoopbackWsEffectRpcTransport;
    readonly renewAt: number;
    readonly bootstrapSecret: string;
  } | undefined;
  private generation = 0;
  private stop = new AbortController();
  private timer: ReturnType<typeof setTimeout> | undefined;
  private refresh: Promise<void> | undefined;

  constructor(private readonly options: {
    readonly port: number;
    readonly scopes: readonly EngineScope[] | (() => EngineScope[]);
    readonly readBootstrap: () => EngineBootstrapSecrets;
    readonly onChange: (lease: StockEngineLease | null, scopes: EngineScope[]) => void;
    readonly now: () => number;
  }) {}

  getLease = (): StockEngineLease | null => {
    const lease = this.current?.lease;
    return lease && !this.stop.signal.aborted && !stockEngineLeaseSignal(lease).aborted &&
      lease.expiresAt > this.options.now() ? lease : null;
  };

  async start(): Promise<void> {
    await this.refreshLease();
  }

  private async poll(): Promise<void> {
    const { port, now } = this.options;
    try {
      const scopes = typeof this.options.scopes === "function" ? this.options.scopes() : [...this.options.scopes];
      const secrets = this.options.readBootstrap();
      const active = this.current;
      if (active && !stockEngineLeaseSignal(active.lease).aborted && now() < active.renewAt &&
          active.transport.grantedScopes.size === scopes.length && scopes.every(scope => active.transport.grantedScopes.has(scope)) &&
          active.lease.readinessSecret === secrets.readinessSecret && active.bootstrapSecret === secrets.bootstrapSecret) {
        const response = await requestStockEngine(active.lease, "/api/auth/session", "GET",
          AbortSignal.any([this.stop.signal, AbortSignal.timeout(2_000)]), async () => {});
        await response.body?.cancel();
        if (response.ok) return;
      }
      const issued = now();
      const exchanged = await verifyReadinessAndExchangeOnSingleConnection({
        port, ...secrets, requiredScopes: scopes, nowMs: issued, timeoutMs: 3_000,
        isChildAlive: () => !this.stop.signal.aborted,
      });
      this.stop.signal.throwIfAborted();
      const lifetime = exchanged.expiresInSec * 1_000;
      const lease = Object.freeze({
        port, readinessSecret: secrets.readinessSecret, generation: ++this.generation,
        token: exchanged.accessToken, expiresAt: issued + lifetime,
      });
      const transport = new LoopbackWsEffectRpcTransport({
        endpointUrl: `http://127.0.0.1:${port}`, sessionToken: lease.token,
        grantedScopes: scopes, authenticatedLease: lease,
      });
      this.current = {
        lease, transport, bootstrapSecret: secrets.bootstrapSecret,
        renewAt: lease.expiresAt - Math.min(60_000, lifetime / 5),
      };
      void active?.transport.close();
      this.options.onChange(lease, scopes);
    } catch {
      const prior = this.current;
      this.current = undefined;
      void prior?.transport.close();
      if (!this.stop.signal.aborted) this.options.onChange(null, []);
    }
  }

  private refreshLease(): Promise<void> {
    if (this.stop.signal.aborted) return Promise.resolve();
    if (!this.refresh) {
      clearTimeout(this.timer);
      this.refresh = this.poll().finally(() => {
        this.refresh = undefined;
        if (this.stop.signal.aborted) return;
        const delay = Math.max(50, Math.min(HEALTH_INTERVAL_MS,
          this.current ? this.current.renewAt - this.options.now() : HEALTH_INTERVAL_MS));
        this.timer = setTimeout(() => void this.refreshLease(), delay);
        this.timer.unref();
      });
    }
    return this.refresh;
  }

  private async adapter() {
    if (!this.getLease()) await this.refreshLease();
    if (!this.getLease() || !this.current) throw new EngineAdapterError("engine_unavailable", "Engine lease is unavailable.", 503);
    return this.current.transport;
  }

  async call<TResult>(method: string, params: Record<string, unknown>, beforeDispatch?: () => void) {
    return (await this.adapter()).call<TResult>(method, params, beforeDispatch);
  }

  async subscribe(
    method: string,
    params: Record<string, unknown>,
    handlers: EngineSubscriptionHandlers,
    beforeDispatch?: () => void,
  ) {
    return (await this.adapter()).subscribe(method, params, handlers, beforeDispatch);
  }

  async close() {
    this.stop.abort();
    clearTimeout(this.timer);
    const prior = this.current;
    this.current = undefined;
    await prior?.transport.close();
  }
}
