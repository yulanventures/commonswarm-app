/**
 * CLI handlers for `cswarm daemon start|status|stop` (Phase B1).
 */
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { DaemonSecurityError } from "./auth.js";
import { LocalDaemonClient, verifyDaemonRuntime } from "./client.js";
import { LocalDaemonServer } from "./server.js";
import type { LocalDaemonTransportKind } from "./types.js";

export function defaultDaemonHome(): string {
  return join(homedir(), ".commonswarm", "daemon");
}

export interface DaemonCliStartOptions {
  readonly daemonHome?: string;
  readonly transport?: LocalDaemonTransportKind;
  readonly port?: number;
  readonly workspaceRoots?: readonly string[];
  readonly allowedOrigins?: readonly string[];
  readonly allowTerminal?: boolean;
  readonly t3Home?: string;
  readonly t3Project?: string;
  readonly t3Thread?: string;
  readonly t3AuthTokenFile?: string;
  readonly json?: boolean;
}

export function createProductionLocalDaemonServer(options: DaemonCliStartOptions): LocalDaemonServer {
  const daemonHome = resolve(options.daemonHome ?? defaultDaemonHome());
  const t3Binding =
    options.t3Home || options.t3Project || options.t3Thread
      ? (() => {
          if (!options.t3Home || !options.t3Project || !options.t3Thread) {
            throw new DaemonSecurityError(
              "invalid_t3_binding",
              "--t3-home, --t3-project, and --t3-thread must all be provided together.",
              400,
            );
          }
          return {
            t3Home: options.t3Home,
            projectId: options.t3Project,
            threadId: options.t3Thread,
            ...(options.t3AuthTokenFile ? { authTokenFile: options.t3AuthTokenFile } : {}),
          };
        })()
      : null;

  return new LocalDaemonServer({
    daemonHome,
    transport: options.transport,
    port: options.port,
    workspaceRoots: options.workspaceRoots,
    allowedOrigins: options.allowedOrigins,
    allowTerminal: Boolean(options.allowTerminal),
    t3Binding,
  });
}

export async function startLocalDaemonForeground(options: DaemonCliStartOptions): Promise<void> {
  const server = createProductionLocalDaemonServer(options);

  const metadata = await server.start();
  if (options.json) {
    process.stdout.write(`${JSON.stringify({ status: "started", ...metadata })}\n`);
  } else {
    process.stdout.write(
      `cswarm daemon listening (${metadata.transport}) at ${metadata.endpoint} (pid ${metadata.pid}, token ${metadata.tokenFile})\n`,
    );
  }

  await new Promise<void>((resolveStop) => {
    const shutdown = () => {
      process.off("SIGINT", shutdown);
      process.off("SIGTERM", shutdown);
      void server.close().finally(resolveStop);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  });
}

export async function readLocalDaemonStatus(options: { readonly daemonHome?: string; readonly json?: boolean }): Promise<void> {
  const daemonHome = resolve(options.daemonHome ?? defaultDaemonHome());
  const client = await LocalDaemonClient.connectFromHome(daemonHome);
  const [health, providers, t3] = await Promise.all([
    client.health(),
    client.listProviders(),
    client.getT3Status(),
  ]);
  const payload = { health, providers, t3 };
  if (options.json) {
    process.stdout.write(`${JSON.stringify(payload)}\n`);
  } else {
    process.stdout.write(
      `cswarm daemon ok (pid ${health.pid}, transport ${health.transport}, active runs ${health.activeRunCount}, providers: ${providers.map((p) => p.id).join(", ")})\n`,
    );
  }
}

export async function stopLocalDaemon(options: { readonly daemonHome?: string; readonly json?: boolean }): Promise<void> {
  const daemonHome = resolve(options.daemonHome ?? defaultDaemonHome());
  const verified = await verifyDaemonRuntime(daemonHome);
  // Prove cryptographically via the 0600 per-instance token that the live PID is genuinely
  // our daemon instance before sending SIGTERM (prevents signaling a recycled PID).
  const client = new LocalDaemonClient({
    metadata: verified.metadata,
    token: verified.token,
  });
  const health = await client.health();
  if (health.daemonId !== verified.metadata.daemonId || health.pid !== verified.metadata.pid) {
    throw new DaemonSecurityError(
      "daemon_identity_mismatch",
      "Running daemon identity did not match daemon-runtime.json; refusing to send SIGTERM.",
      409,
    );
  }
  process.kill(verified.metadata.pid, "SIGTERM");
  if (options.json) {
    process.stdout.write(`${JSON.stringify({ status: "stopping", pid: verified.metadata.pid, daemonId: verified.metadata.daemonId })}\n`);
  } else {
    process.stdout.write(`Sent SIGTERM to cswarm daemon pid ${verified.metadata.pid}.\n`);
  }
}
