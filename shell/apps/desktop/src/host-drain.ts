import { setTimeout as delay } from "node:timers/promises";
import type { BrokerIpcClient } from "../../../../src/host/broker/ipc.js";
import type { EmbeddedHostSupervisor } from "./embedded-host.js";

// Older brokers use the same forbidden code for missing and unauthorized methods.
export function isLegacyOwnerMethodRefusal(error: unknown, method: string): boolean {
  const { code, message } = (error ?? {}) as { code?: string; message?: string };
  return code === "unknown_method" || code === "ipc_method_unknown" ||
    (code === "ipc_method_forbidden" && message === `Method "${method}" is forbidden on owner.sock.`);
}

type Status = { draining: boolean; idle: boolean };
type QuitChoice = (waiting: boolean) => Promise<boolean>;
const quitNow = Symbol("quit now");
interface Attempt {
  kind: "quit" | "update";
  abort: AbortController;
  waiting: boolean;
  choice?: Promise<void>;
}

// Cancel even during a slow projection scan. The dedicated client stays open
// to acknowledge end_drain, and no work socket is aborted.
async function observe(client: BrokerIpcClient, signal: AbortSignal) {
  let cancel!: () => void;
  const cancelled = new Promise<undefined>(resolve => { cancel = () => resolve(undefined); });
  signal.addEventListener("abort", cancel, { once: true });
  try {
    return await Promise.race([client.call<Status>("drain_status"), cancelled]);
  } finally {
    signal.removeEventListener("abort", cancel);
  }
}

// A single attempt owns both the quit decision and the owner socket. Keep all
// work sockets, including the stock bridge, intact until commit.
export class DesktopHostDrain {
  private current?: Attempt;
  private loggedLegacy = false;

  constructor(private readonly host: EmbeddedHostSupervisor | null) {}

  cancelUpdate() {
    if (this.current?.kind !== "update" || !this.current.waiting || this.current.abort.signal.aborted) return false;
    this.current.abort.abort();
    return true;
  }

  private choose(attempt: Attempt, ask: QuitChoice) {
    const waiting = attempt.waiting;
    attempt.choice ??= ask(waiting).catch(() => false).then(confirmed => {
      if (waiting) {
        // Wake the original attempt, including a pending status read. Only it
        // owns the fence and knows whether to quit or install.
        if (confirmed) attempt.abort.abort(quitNow);
      } else if (confirmed) {
        attempt.waiting = true;
      } else {
        attempt.abort.abort();
      }
    }).finally(() => { attempt.choice = undefined; });
    return attempt.choice;
  }

  async quit(ask: QuitChoice, commit: () => Promise<void>) {
    if (this.current) {
      if (this.current.waiting && !this.current.abort.signal.aborted) {
        await this.choose(this.current, ask);
      }
      return;
    }
    await this.run("quit", commit, ask);
  }

  update(commit: () => Promise<void>, waiting: (busy: boolean) => void) {
    return this.run("update", commit, undefined, waiting);
  }

  private async run(kind: Attempt["kind"], commit: () => Promise<void>, ask?: QuitChoice,
    waiting?: (busy: boolean) => void): Promise<boolean> {
    if (this.current) return false;
    const attempt: Attempt = { kind, abort: new AbortController(), waiting: false };
    this.current = attempt;
    const { signal } = attempt.abort;
    let client: BrokerIpcClient | undefined;
    let fenced = false;
    let committed = false;
    let external = false;
    let release: (() => void) | undefined;
    try {
      if (this.host) {
        release = await this.host.reserveShutdown();
        const status = this.host.getStatus();
        external = status.mode !== "embedded";
        if (!external || (kind === "update" && this.host.isLocalOwnerAttached())) {
          client = await this.host.openDrainConnection();
        }
      }
      if (client) {
        // Busy Cmd+Q is only a question. An idle answer still needs the
        // fence and a second observation to cover concurrent admission.
        if (ask && (await client.call<Status>("drain_status")).idle !== true) {
          await this.choose(attempt, ask);
          if (signal.aborted) return false;
        }
        try {
          const result = await client.call<Status>("begin_drain");
          if (result?.draining !== true) throw new Error("Host did not confirm drain.");
          fenced = true;
        } catch (error) {
          if (!external || !isLegacyOwnerMethodRefusal(error, "begin_drain")) throw error;
          if (!this.loggedLegacy) {
            console.info("External host does not support drain. Detaching for update.");
            this.loggedLegacy = true;
          }
        }
        if (fenced && waiting) {
          attempt.waiting = true;
          waiting(true);
        }
        while (fenced && !signal.aborted) {
          const state = await observe(client, signal);
          if (!signal.aborted && attempt.choice) await attempt.choice;
          if (signal.aborted) break;
          if (state?.draining !== true) throw new Error("Host drain lost.");
          if (state.idle === true) break;
          if (!attempt.waiting && ask) await this.choose(attempt, ask);
          await delay(1000, undefined, { signal }).catch(() => {});
        }
        if (signal.aborted && signal.reason !== quitNow) return false;
      }
      attempt.waiting = false;
      waiting?.(false);
      await commit();
      committed = true;
      return true;
    } finally {
      try {
        // A detached daemon survives the update and must resume admission.
        if (client && fenced && (!committed || external)) await client.call("end_drain");
      } finally {
        client?.close();
        release?.();
        this.current = undefined;
        if (attempt.waiting) waiting?.(false);
      }
    }
  }
}
