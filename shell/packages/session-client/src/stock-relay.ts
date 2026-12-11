import { STOCK_ID, stockRecord, type StockTunnelMethod } from "../../contracts/src/stock-scope.ts";
import { RelaySessionClient, type RelaySessionClientOptions } from "./relay-client.ts";
import { resolveRelayE2eeV2Limits, type RelayE2eeV2ClientConfig } from "./relay-e2ee-v2.ts";

export interface StockRelayRegistration {
  readonly reference: string;
  readonly environmentId: string;
}

export interface StockRelayEvent {
  readonly id: string;
  readonly kind: "open" | "close" | "message" | "reset";
  readonly frame?: string;
}

type ScopedTarget = {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly controlKeyEpoch: number;
  readonly bindingId: string;
  readonly bindingEpoch: number;
};

export type StockRelayOptions = Pick<RelaySessionClientOptions,
  "apiUrl" | "anonKey" | "pinned" | "getAccessToken" | "webSocketFactory" | "fetchFn" |
  "relayUrl" | "allowInsecureLoopbackForTests" | "mainProcessAuth" | "cryptoProvider"> & {
  readonly target: ScopedTarget;
  readonly relayE2eeV2: RelayE2eeV2ClientConfig;
  readonly onClosed: () => void;
  readonly onRotate?: () => void;
};

export class StockRelayUnsupportedBindingError extends Error {
  readonly reason: "channel_wake_only";

  constructor(reason: "channel_wake_only") {
    super(`Remote stock is unsupported for this binding (${reason}).`);
    this.name = "StockRelayUnsupportedBindingError";
    this.reason = reason;
  }
}

type Reply = { ok: true; data: unknown } | { ok: false; reason?: "channel_wake_only" };
const DENIED: Reply = { ok: false };
const MAX_PENDING = 64;
const MAX_MESSAGE_BYTES = 384 * 1024;
const DEADLINE_MS = 10_000;

export class StockRelayConnection {
  private readonly client: RelaySessionClient;
  private readonly listeners = new Set<(event: StockRelayEvent) => void>();
  private readonly pending = new Map<string, (result: Reply) => void>();
  private stopped = false;
  private rotation: ReturnType<typeof setTimeout> | undefined;
  private registration: Promise<StockRelayRegistration> | undefined;

  constructor(private readonly options: StockRelayOptions) {
    const target = options.target;
    const workspaceId = options.pinned.workspaceId ?? "";
    if (!workspaceId || workspaceId !== options.relayE2eeV2.workspaceId || target.bindingId === "-") {
      throw new Error("A committed, workspace-scoped stock binding is required.");
    }
    this.client = new RelaySessionClient({
      ...options,
      target: { lane: "owner", bindingId: target.bindingId },
      ...(options.mainProcessAuth ? { localBrokerTarget: target, stockControlKeyEpoch: target.controlKeyEpoch } : {}),
      relayE2eeV2: {
        ...options.relayE2eeV2,
        onSessionEstablished: (detail) => {
          const { maxSessionAgeMs } = resolveRelayE2eeV2Limits(options.relayE2eeV2.limits);
          const lead = Math.min(60_000, Math.floor(maxSessionAgeMs / 5));
          if (options.onRotate) this.rotation = setTimeout(options.onRotate, maxSessionAgeMs - lead);
          options.relayE2eeV2.onSessionEstablished?.(detail);
        },
        onRekeyRequired: (detail) => {
          options.relayE2eeV2.onRekeyRequired?.(detail);
          this.dispose();
        },
      },
      expectedWorkspaceId: workspaceId,
      autoReconnect: false,
      preferLocalDirect: false,
      checkStockTicket: (ticket) => ticket.device_id === target.deviceId &&
        ticket.device_generation === target.deviceGeneration && ticket.control_key_epoch === target.controlKeyEpoch &&
        ticket.binding_id === target.bindingId && ticket.binding_epoch === target.bindingEpoch,
      onStateChange: (state) => {
        if (state === "closed" || state === "disposed") this.dispose();
      },
      onDeliveryError: () => this.dispose(),
      onStockMessage: (kind, payload) => {
        if (!this.current() || typeof payload?.id !== "string" || !STOCK_ID.test(payload.id)) return;
        if (kind === "stock_response") {
          this.pending.get(payload.id)?.(
            payload.ok === true
              ? { ok: true, data: payload.data }
              : payload.reason === "channel_wake_only"
                ? { ok: false, reason: "channel_wake_only" }
                : DENIED,
          );
        } else if (payload.kind === "open" || payload.kind === "close" ||
            (payload.kind === "message" && typeof payload.frame === "string")) {
          const event: StockRelayEvent = {
            id: payload.id, kind: payload.kind, ...(typeof payload.frame === "string" ? { frame: payload.frame } : {}),
          };
          for (const listener of this.listeners) listener(event);
        }
      },
    });
  }

  private current(): boolean {
    return !this.stopped && this.options.pinned.isCurrent(this.options.pinned.workspaceId) &&
      this.options.relayE2eeV2.checkLiveAuthority?.() !== false;
  }

  connect(): Promise<StockRelayRegistration> {
    if (!this.registration) {
      let timer: ReturnType<typeof setTimeout>;
      const deadline = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error("The scoped host did not connect.")), DEADLINE_MS);
      });
      const attempt = this.client.connect().then(async () => {
        const result = await this.invoke("register", {});
        if (!result.ok && result.reason === "channel_wake_only") {
          throw new StockRelayUnsupportedBindingError("channel_wake_only");
        }
        const row = result.ok ? stockRecord(result.data) : null;
        if (!this.current() || typeof row?.reference !== "string" || !STOCK_ID.test(row.reference) ||
            typeof row?.environmentId !== "string" || !STOCK_ID.test(row.environmentId)) {
          throw new Error("The scoped environment is unavailable.");
        }
        return { reference: row.reference, environmentId: row.environmentId };
      });
      this.registration = Promise.race([attempt, deadline]).catch(error => {
        this.dispose();
        throw error;
      }).finally(() => clearTimeout(timer));
    }
    return this.registration;
  }

  async invoke(method: StockTunnelMethod, payload: Record<string, unknown>): Promise<Reply> {
    if (!this.current() || this.pending.size >= MAX_PENDING || Object.hasOwn(payload, "headers") ||
        new TextEncoder().encode(JSON.stringify(payload)).byteLength > MAX_MESSAGE_BYTES) return DENIED;
    const id = crypto.randomUUID();
    return new Promise<Reply>((resolve) => {
      const finish = (result: Reply) => {
        clearTimeout(timer);
        this.pending.delete(id);
        resolve(this.current() ? result : DENIED);
      };
      const timer = setTimeout(() => {
        finish(DENIED);
        this.dispose();
      }, DEADLINE_MS);
      this.pending.set(id, finish);
      void this.client.sendStockRequest({ id, method, payload }).catch(() => finish(DENIED));
    });
  }

  onEvent(listener: (event: StockRelayEvent) => void): () => void {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  }

  dispose(): void {
    if (this.stopped) return;
    this.stopped = true;
    clearTimeout(this.rotation);
    this.client.dispose();
    for (const finish of this.pending.values()) finish(DENIED);
    for (const listener of this.listeners) listener({ id: "*", kind: "reset" });
    this.listeners.clear();
    this.options.onClosed();
  }
}
