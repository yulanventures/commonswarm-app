import { randomBytes } from "node:crypto";
import { mkdtemp, mkdir, realpath, rm, writeFile } from "node:fs/promises";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { brokerAdapterScopes, brokerEngineScopes, createDefaultHostPolicy, type HostPolicy } from "../../src/host/broker/policy.js";
import { EngineAdapter, LoopbackWsEffectRpcTransport } from "../../src/host/engine-adapter/client.js";
import { allocateLoopbackPort, spawnBundledEngine, verifyBundledEngineDirectory,
  verifyReadinessAndExchangeOnSingleConnection, type ProviderMcpIssuancePipeConfig } from "../../src/host/engine-adapter/embedded-launcher.js";
import { readLocalEngineProjects } from "../../src/host/engine-adapter/local-project.js";
import { enableLocalProjectProvider } from "../../src/host/engine-adapter/local-provider-settings.js";
import { openLocalOwnerSession } from "../../src/host/engine-adapter/local-owner-session.js";

interface EngineFixture {
  port: number;
  containsEngineSecret(value: string): boolean;
  adapter: EngineAdapter;
  transport: LoopbackWsEffectRpcTransport;
  settings: LoopbackWsEffectRpcTransport;
  projectId: string;
  workspaceRoot: string;
  enableProvider(provider: string, targetProjectId?: string): Promise<void>;
  connectBroker(policy: HostPolicy, managedWorkspace?: string): Promise<Pick<EngineFixture, "transport" | "adapter">>;
}

export async function withBundledEngine(
  engineDir: string, run: (fixture: EngineFixture) => Promise<void>,
  initialSettings?: Readonly<Record<string, unknown>>,
  providerMcpIssuance?: ProviderMcpIssuancePipeConfig,
  persistentRoot?: string,
  launcherOptions?: {
    readonly enableProviderUpdateChecks?: boolean;
    readonly lockProviderUpdateChecks?: boolean;
  },
) {
  const manifest = verifyBundledEngineDirectory({
    engineDir, expectedPinnedCommit: "bf1adc825c4bb49a94a6bd0abcabc8e58073b8d5", allowMissingSourceMaps: true,
  });
  const root = persistentRoot ?? await realpath(await mkdtemp(join(tmpdir(), "commonswarm-pinned-engine-")));
  const workspaceRoot = join(root, "Workspace");
  await mkdir(workspaceRoot, { recursive: true });
  if (initialSettings) {
    const userdata = join(root, "engine", "userdata");
    await mkdir(userdata, { recursive: true, mode: 0o700 });
    await writeFile(join(userdata, "settings.json"), JSON.stringify(initialSettings), { mode: 0o600 });
  }
  const port = await allocateLoopbackPort();
  const readinessSecret = randomBytes(32).toString("hex");
  const bootstrapSecret = randomBytes(32).toString("hex");
  const { child } = spawnBundledEngine({
    defaultWorktreesDirectory: join(workspaceRoot, ".commonswarm-worktrees"),
    workspaceDir: workspaceRoot, port, readinessSecret, bootstrapSecret, providerMcpIssuance,
    ...(typeof launcherOptions?.enableProviderUpdateChecks === "boolean"
      ? { enableProviderUpdateChecks: launcherOptions.enableProviderUpdateChecks }
      : {}),
    ...(typeof launcherOptions?.lockProviderUpdateChecks === "boolean"
      ? { lockProviderUpdateChecks: launcherOptions.lockProviderUpdateChecks }
      : {}),
    engineEntryPath: manifest.entryPath, engineHome: join(root, "engine"),
    nodeExecPath: process.execPath, runAsNode: false, userHome: root,
    parentEnv: { PATH: process.env.PATH, HOME: root, TMPDIR: root },
  });
  child.stderr?.resume();
  const exited = once(child, "exit");
  const secrets = [bootstrapSecret, readinessSecret];
  const transports: LoopbackWsEffectRpcTransport[] = [];
  try {
    // A new bootstrap bearer replaces the preceding bearer. Issue each witness in order.
    const connectBroker = async (policy: HostPolicy, managedWorkspace?: string) => {
      const requiredScopes = brokerEngineScopes(policy, managedWorkspace);
      const token = await verifyReadinessAndExchangeOnSingleConnection({
        port, bootstrapSecret, readinessSecret, requiredScopes,
        isChildAlive: () => child.exitCode === null && child.signalCode === null,
      });
      secrets.push(token.accessToken);
      const transport = new LoopbackWsEffectRpcTransport({
        endpointUrl: `ws://127.0.0.1:${port}`, sessionToken: token.accessToken, grantedScopes: requiredScopes,
      });
      transports.push(transport);
      return { transport, adapter: new EngineAdapter({ transport, grantedScopes: brokerAdapterScopes(requiredScopes) }) };
    };
    // The engine bootstraps a project. This standalone broker has no managed workspace.
    const { transport, adapter } = await connectBroker(createDefaultHostPolicy());
    const settings = await openLocalOwnerSession({ port, readinessSecret, bootstrapSecret, requiredScopes: ["orchestration:read", "settings:write"] });
    transports.push(settings);
    const project = (await readLocalEngineProjects(transport)).find(value => value.workspaceRoot === workspaceRoot);
    if (!project) throw new Error("The pinned engine did not bootstrap the selected project.");
    const projectId = project.id;
    await run({ adapter, transport, settings, projectId, workspaceRoot, port,
      containsEngineSecret: (value) => secrets.some((secret) => value.includes(secret)),
      enableProvider: (provider, target = projectId) => enableLocalProjectProvider(settings, target, provider, () => {}),
      connectBroker });
  } finally {
    for (const transport of transports) await transport.close();
    child.kill("SIGTERM");
    const timeout = setTimeout(() => child.kill("SIGKILL"), 4000);
    try { await exited; } finally { clearTimeout(timeout); }
    if (!persistentRoot) await rm(root, { recursive: true, force: true });
  }
}
