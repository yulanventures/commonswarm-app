/**
 * Separate child-process worker entrypoint for CommonSwarm Desktop's embedded host runtime.
 *
 * Keeps `HostBroker` (`--role broker`) and untrusted network-facing `RelayBridge`
 * (`--role bridge`) in distinct OS processes with scrubbed environments and private
 * stdin-pipe bootstrap delivery (zero secrets in argv, env, or disk):
 * - `--role broker` receives `{ stateDir, apiUrl, anonKey, relayUrl, engineUrl,
 *   engineToken, ownerUserId, ownerAuthToken, bridgeAuthToken, jwksFile? }`.
 * - `--role bridge` receives ONLY `{ bridgeSocketPath, bridgeAuthToken, apiUrl,
 *   anonKey, relayUrl }` — NEVER engine tokens, ownerAuthToken, or broker state paths.
 */
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  STOCK_ENGINE_IDENTITY_DRIFT, invalidateStockEngineLease, isStockEngineEnvironmentId, stockEngineLeaseSignal,
} from "../broker/stock-engine-lease.js";
import { HostBridgeRunner, HostBrokerSupervisor } from "./runtime.js";

export interface EmbeddedBrokerBootstrapPayload {
  readonly build?: import("../versions.js").HostBuild;
  readonly verifiedCodexChannelWake?: boolean;
  readonly role: "broker";
  readonly stateDir: string;
  readonly apiUrl: string;
  readonly anonKey?: string;
  readonly relayUrl?: string;
  readonly engineUrl: string;
  readonly engineToken: string;
  readonly stockEngine?: {
    readonly port: number;
    readonly readinessSecret: string;
    readonly expiresAt: number;
    readonly engineEnvironmentId: string;
  };
  readonly engineHome: string;
  readonly ownerUserId?: string;
  readonly ownerAuthToken: string;
  readonly bridgeAuthToken: string;
  readonly jwksFile?: string;
}

export interface EmbeddedBridgeBootstrapPayload {
  readonly role: "bridge";
  readonly bridgeSocketPath: string;
  readonly wakeSeatsFile: string;
  readonly wakeStateDir: string;
  readonly bridgeAuthToken: string;
  readonly apiUrl: string;
  readonly anonKey?: string;
  readonly relayUrl: string;
  readonly allowInsecureLocalhostWsForTests?: boolean;
}

export type EmbeddedWorkerBootstrapPayload =
  | EmbeddedBrokerBootstrapPayload
  | EmbeddedBridgeBootstrapPayload;

async function readBootstrapLineFromStdin(timeoutMs = 10_000): Promise<string> {
  return await new Promise<string>((resolveLine, rejectLine) => {
    let settled = false;
    let buf = "";

    const cleanup = () => {
      clearTimeout(timer);
      process.stdin.off("data", onData);
      process.stdin.off("end", onEnd);
      process.stdin.off("error", onError);
    };

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      rejectLine(err);
    };

    const succeed = (line: string) => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        process.stdin.pause();
        process.stdin.destroy();
      } catch {
        // ignore
      }
      resolveLine(line);
    };

    const onData = (chunk: Buffer | string) => {
      buf += typeof chunk === "string" ? chunk : chunk.toString("utf8");
      if (Buffer.byteLength(buf, "utf8") > 128 * 1024) {
        fail(new Error("Bootstrap payload exceeded 128 KiB limit."));
        return;
      }
      const nl = buf.indexOf("\n");
      if (nl !== -1) {
        succeed(buf.slice(0, nl).trim());
      }
    };

    const onEnd = () => {
      const trimmed = buf.trim();
      if (trimmed.length > 0) succeed(trimmed);
      else fail(new Error("Bootstrap stdin closed without payload."));
    };

    const onError = (err: Error) => fail(err);

    const timer = setTimeout(() => {
      fail(new Error("Timed out reading embedded host bootstrap payload from stdin."));
    }, timeoutMs);
    timer.unref?.();

    process.stdin.setEncoding("utf8");
    process.stdin.on("data", onData);
    process.stdin.on("end", onEnd);
    process.stdin.on("error", onError);
    process.stdin.resume();
  });
}

function parseWorkerRoleArg(argv: readonly string[]): "broker" | "bridge" {
  const idx = argv.indexOf("--role");
  const role = idx >= 0 ? argv[idx + 1] : undefined;
  if (role === "broker" || role === "bridge") return role;
  throw new Error(`Embedded host worker requires --role broker|bridge (got ${String(role)}).`);
}

export async function runEmbeddedHostWorker(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
  const expectedRole = parseWorkerRoleArg(argv);
  const raw = await readBootstrapLineFromStdin();
  const payload = JSON.parse(raw) as EmbeddedWorkerBootstrapPayload;
  if (!payload || typeof payload !== "object" || payload.role !== expectedRole) {
    throw new Error(`Bootstrap payload role mismatch (expected ${expectedRole}).`);
  }

  let shuttingDown = false;
  if (payload.role === "broker") {
    const candidate = payload.stockEngine;
    const lease = candidate && Number.isSafeInteger(candidate.port) &&
      payload.engineUrl === `http://127.0.0.1:${candidate.port}` &&
      /^[a-f0-9]{64}$/.test(candidate.readinessSecret) && Number.isSafeInteger(candidate.expiresAt) &&
      isStockEngineEnvironmentId(candidate.engineEnvironmentId)
      ? Object.freeze({ ...candidate, token: payload.engineToken, generation: 1 }) : null;
    if (candidate !== undefined && !lease) throw new Error("Invalid embedded stock engine lease.");
    const supervisor = new HostBrokerSupervisor({
      stateDir: payload.stateDir,
      embeddedBuild: payload.build,
      verifiedCodexChannelWake: payload.verifiedCodexChannelWake === true,
      embeddedWorkspace: join(payload.stateDir, "Workspace"),
      apiUrl: payload.apiUrl,
      ...(payload.anonKey ? { anonKey: payload.anonKey } : {}),
      ...(payload.relayUrl ? { relayUrl: payload.relayUrl } : {}),
      engineUrl: payload.engineUrl,
      engineToken: payload.engineToken,
      ...(lease ? { getStockEngineLease: () => stockEngineLeaseSignal(lease).aborted ? null : lease } : {}),
      engineHome: payload.engineHome,
      ...(payload.ownerUserId ? { ownerUserId: payload.ownerUserId } : {}),
      ...(payload.jwksFile ? { jwksFile: payload.jwksFile } : {}),
      ownerAuthToken: payload.ownerAuthToken,
      bridgeAuthToken: payload.bridgeAuthToken,
      hardened: false,
    });

    const shutdown = async () => {
      if (shuttingDown) return;
      shuttingDown = true;
      if (lease) invalidateStockEngineLease(lease);
      await supervisor.stop().catch(() => undefined);
      process.exit(0);
    };
    if (lease) stockEngineLeaseSignal(lease).addEventListener("abort", () => {
      if (shuttingDown) return;
      process.stdout.write(STOCK_ENGINE_IDENTITY_DRIFT + "\n", () => void shutdown());
    }, { once: true });
    process.once("SIGTERM", () => void shutdown());
    process.once("SIGINT", () => void shutdown());

    const status = await supervisor.start();
    process.stdout.write(
      `${JSON.stringify({
        status: "running",
        role: "broker",
        pid: process.pid,
        ownerSocketPath: supervisor.ownerSocketPath,
        bridgeSocketPath: supervisor.bridgeSocketPath,
        deviceId: status.device_id,
        deviceGeneration: status.device_generation,
        ownerUserId: status.owner_user_id,
        engineReady: status.engine.ready,
        brokerReady: status.broker.ready,
      })}\n`,
    );
    return;
  }

  const runner = new HostBridgeRunner({
    bridgeSocketPath: payload.bridgeSocketPath,
    wakeSeatsFile: payload.wakeSeatsFile,
    wakeStateDir: payload.wakeStateDir,
    bridgeStatusPath: join(payload.wakeStateDir, "bridge_status.json"),
    manageEmbeddedWakeSeats: true,
    bridgeAuthToken: payload.bridgeAuthToken,
    apiUrl: payload.apiUrl,
    ...(payload.anonKey ? { anonKey: payload.anonKey } : {}),
    relayUrl: payload.relayUrl,
    allowInsecureLocalhostWsForTests: payload.allowInsecureLocalhostWsForTests === true,
    hardened: false,
  });

  let reloading = false;
  let reloadPending = false;
  const reload = () => {
    if (shuttingDown) return;
    if (reloading) { reloadPending = true; return; }
    reloading = true;
    void runner.reloadWakeSeats().catch(() => undefined).finally(() => {
      reloading = false;
      if (reloadPending) { reloadPending = false; reload(); }
    });
  };
  const timer = setInterval(reload, 30_000);
  timer.unref();
  process.on("SIGHUP", reload);

  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(timer);
    process.off("SIGHUP", reload);
    await runner.stop().catch(() => undefined);
    process.exit(0);
  };
  process.once("SIGTERM", () => void shutdown());
  process.once("SIGINT", () => void shutdown());

  const status = await runner.start();
  process.stdout.write(
    `${JSON.stringify({
      status: "running",
      role: "bridge",
      pid: process.pid,
      relayReady: status.relay.ready,
      relayState: status.relay.state,
    })}\n`,
  );
}

declare const __CS_BUNDLED_EMBEDDED_WORKER__: boolean | undefined;

if (
  (typeof __CS_BUNDLED_EMBEDDED_WORKER__ === "undefined" || !__CS_BUNDLED_EMBEDDED_WORKER__) &&
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  runEmbeddedHostWorker().catch((err) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`CommonSwarm embedded host worker failed: ${msg}\n`);
    process.exit(1);
  });
}
