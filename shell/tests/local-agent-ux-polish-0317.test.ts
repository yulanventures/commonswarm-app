import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import test from "node:test";
import { build as esbuild } from "esbuild";
import { chromium } from "playwright-core";
import {
  DiagnosticLogBuffer,
  formatDiagnosticLogText,
  normalizeDiagnosticAction,
} from "../packages/contracts/src/debug-log.ts";
import { StaleContextError } from "../packages/runtime/src/index.ts";
import { fileActionErrorMessage } from "../packages/runtime/src/workspace-files.ts";
import {
  MemoryRemoteAgentLaunchStorage,
  executeOrResumeRemoteAgentLaunch,
  type HostDeviceDescriptor,
} from "../packages/session-client/src/index.ts";
import {
  formatProviderDisplayName,
  formatProviderReadiness,
  formatRuntimeModeDescription,
  resolveHostDevicePresence,
} from "../apps/web/src/agent-dm/model.ts";
import { renameActiveSettingsWorkspace } from "../apps/web/src/settings/workspace-settings-model.ts";

const SHELL_ROOT = join(import.meta.dirname, "..");

function makeDevice(overrides: Partial<HostDeviceDescriptor> = {}): HostDeviceDescriptor {
  return {
    deviceId: "11111111-1111-4111-8111-111111111111",
    ownerUserId: "22222222-2222-4222-8222-222222222222",
    label: "MacBook Pro",
    deviceGeneration: 1,
    identityPubEd25519: "fake-pub-key",
    capabilities: { providers: ["codex", "claudeAgent", "muse"] },
    lastSeenAt: null,
    revokedAt: null,
    ...overrides,
  };
}

test("unified host presence resolves Online, Online on this Mac (relay disconnected), Starting, Offline, and Revoked identically", () => {
  const nowMs = Date.parse("2026-12-07T12:00:00.000Z");
  const freshSeen = "2026-12-07T11:59:30.000Z";
  const staleSeen = "2026-12-07T11:50:00.000Z";

  // Local embedded host running with relay ready -> Online even if cloud lastSeenAt is stale.
  const localOnline = resolveHostDevicePresence({
    device: makeDevice({ lastSeenAt: staleSeen }),
    isLocalHost: true,
    localRuntime: { state: "running", brokerReady: true, engineReady: true, relayReady: true },
    nowMs,
  });
  assert.equal(localOnline.kind, "online");
  assert.equal(localOnline.reachable, true);
  assert.equal(localOnline.label, "Online");
  assert.equal(localOnline.detail, null);

  // Local embedded host running locally while cloud relay is disconnected -> Online on this Mac + honest relay detail.
  const localRelayDown = resolveHostDevicePresence({
    device: makeDevice({ lastSeenAt: staleSeen }),
    isLocalHost: true,
    localRuntime: { state: "running", brokerReady: true, engineReady: true, relayReady: false },
    nowMs,
  });
  assert.equal(localRelayDown.kind, "local_only");
  assert.equal(localRelayDown.reachable, true);
  assert.equal(localRelayDown.label, "Online on this Mac");
  assert.equal(localRelayDown.detail, "Remote relay disconnected");

  // Local embedded host starting up -> Starting...
  const localStarting = resolveHostDevicePresence({
    device: makeDevice({ lastSeenAt: null }),
    isLocalHost: true,
    localRuntime: { state: "starting", brokerReady: false, engineReady: false, relayReady: false },
    nowMs,
  });
  assert.equal(localStarting.kind, "starting");
  assert.equal(localStarting.reachable, false);
  assert.equal(localStarting.label, "Starting...");

  // Remote host with fresh heartbeat -> Online; with stale heartbeat -> Offline.
  const remoteOnline = resolveHostDevicePresence({
    device: makeDevice({ lastSeenAt: freshSeen }),
    isLocalHost: false,
    localRuntime: null,
    nowMs,
  });
  assert.equal(remoteOnline.kind, "online");
  assert.equal(remoteOnline.reachable, true);
  assert.equal(remoteOnline.label, "Online");

  const remoteOffline = resolveHostDevicePresence({
    device: makeDevice({ lastSeenAt: staleSeen }),
    isLocalHost: false,
    localRuntime: null,
    nowMs,
  });
  assert.equal(remoteOffline.kind, "offline");
  assert.equal(remoteOffline.reachable, false);
  assert.equal(remoteOffline.label, "Offline");

  // Revoked host always reports offline/unreachable even if localRuntime were stale.
  const revoked = resolveHostDevicePresence({
    device: makeDevice({ revokedAt: "2026-12-07T11:55:00.000Z", lastSeenAt: freshSeen }),
    isLocalHost: true,
    localRuntime: { state: "running", brokerReady: true, engineReady: true, relayReady: true },
    nowMs,
  });
  assert.equal(revoked.kind, "offline");
  assert.equal(revoked.reachable, false);
  assert.equal(revoked.label, "Offline");

  // Both AgentsView and HostPairingSection/SettingsView consume resolveHostDevicePresence + App passes localRuntime.
  const agentsViewSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/agents/AgentsView.tsx"), "utf8");
  const hostPairingSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/settings/HostPairingSection.tsx"), "utf8");
  const settingsViewSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/settings/SettingsView.tsx"), "utf8");
  const appSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/App.tsx"), "utf8");

  assert.match(agentsViewSrc, /resolveHostDevicePresence\(/);
  assert.match(hostPairingSrc, /resolveHostDevicePresence\(/);
  assert.match(settingsViewSrc, /resolveHostDevicePresence\(/);
  assert.match(appSrc, /localRuntime:\s*\{[\s\S]*relayReady:\s*localHostStatus\.relayReady/);
});

test("private (0-channel) local agent launch succeeds without #general and LaunchHostThreadDialog defaults to Private", async () => {
  const storage = new MemoryRemoteAgentLaunchStorage();
  const seenCommands: string[] = [];
  let seenBindInboundPolicy: unknown = null;

  const result = await executeOrResumeRemoteAgentLaunch({
    storage,
    originHash: "test-origin",
    pinned: {
      loginId: "login-1",
      userId: "22222222-2222-4222-8222-222222222222",
      workspaceId: "33333333-3333-4333-8333-333333333333",
      viewGeneration: 1,
      isCurrent: () => true,
    },
    workspaceId: "33333333-3333-4333-8333-333333333333",
    deviceId: "11111111-1111-4111-8111-111111111111",
    deviceGeneration: 1,
    agentName: "PrivateLocal",
    channelIds: [],
    projectId: "proj-1",
    cwd: "/tmp/project",
    workspaceStrategy: "direct",
    title: "PrivateLocal",
    prompt: null,
    provider: "codex",
    model: "gpt-5.4",
    runtimeMode: "auto",
    hostPort: {
      launchThread: async (opts) => ({
        threadId: "thread-private-1",
        launchAuthToken: "a".repeat(64),
        launchAuthExpiresAt: "2026-12-08T00:00:00Z",
        cwd: "/tmp/project",
        ack: { ok: true, commandId: opts.commandId ?? "", ack: { thread_id: "thread-private-1" } },
      }),
      bindLaunchedThread: async (opts) => {
        seenBindInboundPolicy = opts.inboundPolicy;
        return {
          ok: true,
          commandId: opts.commandId ?? "",
          ack: {
            binding_id: opts.bindingId,
            binding_epoch: opts.bindingEpoch,
          },
        };
      },
    },
    commandPort: {
      command: async (_pinned, body) => {
        const cmd = body.command as Record<string, unknown>;
        const kind = String(cmd.kind ?? "");
        seenCommands.push(kind);
        if (kind === "create_agent_principal") {
          return { principal: { principal_id: "55555555-5555-4555-8555-555555555555" } };
        }
        if (kind === "bind_agent_thread") {
          return { binding: { binding_id: cmd.binding_id, binding_epoch: 1 } };
        }
        return {};
      },
    },
  });

  assert.equal(result.principalId, "55555555-5555-4555-8555-555555555555");
  assert.ok(result.bindingId.length > 0);
  assert.equal(seenBindInboundPolicy, "owner_only");
  assert.deepEqual(seenCommands, ["create_agent_principal", "bind_agent_thread"]);

  const launchDialogSrc = readFileSync(
    join(SHELL_ROOT, "apps/web/src/agent-dm/LaunchHostThreadDialog.tsx"),
    "utf8",
  );
  assert.match(launchDialogSrc, /Channels \(optional\)/);
  assert.match(launchDialogSrc, /Private \(only you\)/);
  assert.doesNotMatch(launchDialogSrc, /#general \(always\)/);
  assert.match(launchDialogSrc, /Agent permission/);
  assert.match(launchDialogSrc, /This Mac maximum:/);
  assert.match(launchDialogSrc, /Change Mac limit…/);
});

test("human provider display names, readiness badges, and permission descriptions cover all local providers", () => {
  assert.equal(formatProviderDisplayName("codex"), "Codex");
  assert.equal(formatProviderDisplayName("claudeAgent"), "Claude Code");
  assert.equal(formatProviderDisplayName("claude-code"), "Claude Code");
  assert.equal(formatProviderDisplayName("muse"), "Muse");
  assert.equal(formatProviderDisplayName("antigravity"), "Antigravity");
  assert.equal(formatProviderDisplayName("gemini"), "Gemini CLI");
  assert.equal(formatProviderDisplayName("cursor"), "Cursor");
  assert.equal(formatProviderDisplayName("opencode"), "OpenCode");
  assert.equal(formatProviderDisplayName("hermes"), "Hermes");
  assert.equal(formatProviderDisplayName("openclaw"), "OpenClaw");
  assert.equal(formatProviderDisplayName("custom-local\u202e"), "custom-local");

  assert.deepEqual(formatProviderReadiness({ installed: true, status: "ready", authStatus: "authenticated" }), {
    kind: "ready",
    label: "Ready",
  });
  assert.deepEqual(formatProviderReadiness({ installed: true, authStatus: "unauthenticated" }), {
    kind: "sign_in_needed",
    label: "Sign in needed",
  });
  assert.deepEqual(formatProviderReadiness({ installed: true }), {
    kind: "installed",
    label: "Installed",
  });
  assert.deepEqual(formatProviderReadiness({ installed: false }), {
    kind: "not_installed",
    label: "Not installed",
  });

  assert.match(formatRuntimeModeDescription("approval-required"), /Ask before/);
  assert.match(formatRuntimeModeDescription("auto-accept-edits"), /file edits/i);
  assert.match(formatRuntimeModeDescription("auto"), /safe edits/i);
  assert.match(formatRuntimeModeDescription("full-access"), /account permissions/i);

  for (const relPath of [
    "apps/web/src/agent-dm/LaunchHostThreadDialog.tsx",
    "apps/web/src/agent-dm/AgentComposer.tsx",
    "apps/web/src/agent-dm/AgentThreadView.tsx",
    "apps/web/src/agents/AgentsView.tsx",
  ]) {
    const src = readFileSync(join(SHELL_ROOT, relPath), "utf8");
    assert.match(src, /formatProviderDisplayName\(/, `${relPath} must format provider IDs for display`);
  }
});

test("LocalHostSetupDialog pins initial mode against mid-flight status flips and App routes menu setup events", () => {
  const setupDialogSrc = readFileSync(
    join(SHELL_ROOT, "apps/web/src/agents/LocalHostSetupDialog.tsx"),
    "utf8",
  );
  assert.match(setupDialogSrc, /const \[reconnectMode, setReconnectMode\] = useState\(derivedReconnect\);/);
  assert.match(setupDialogSrc, /useEffect\(\(\) => \{[\s\S]*setReconnectMode\(Boolean\(status\?\.deviceId && status\.ownerUserId && status\.state !== "needs_setup"\)\);[\s\S]*\}, \[open\]\);/);
  assert.match(setupDialogSrc, /Setting up this Mac/);
  assert.match(setupDialogSrc, /Finishing setup and opening New agent/);

  const appSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/App.tsx"), "utf8");
  assert.match(appSrc, /onSetupLocalHostRequested\?\.\(\(\) => \{/);
  assert.match(appSrc, /setLocalHostSetupOpen\(true\)/);
});

test("Files error messages stay redacted, use allowlisted diagnostic actions, and expose Retry + Copy debug log", () => {
  const timeoutMsg = fileActionErrorMessage({ code: "request_timeout", message: "Bearer secret_tok_999" }, "download");
  assert.match(timeoutMsg, /request timed out/i);
  assert.doesNotMatch(timeoutMsg, /secret_tok_999|Bearer/);

  const httpMsg = fileActionErrorMessage(
    { status: 502, message: "storage bad gateway secret=top_secret_val" },
    "preview",
  );
  assert.match(httpMsg, /HTTP 502/);
  assert.doesNotMatch(httpMsg, /top_secret_val/);

  const authMsg = fileActionErrorMessage({ status: 401, message: "jwt expired private_case_alpha" }, "download");
  assert.match(authMsg, /sign in again/i);
  assert.doesNotMatch(authMsg, /private_case_alpha/);

  for (const action of ["download_storage", "preview_storage", "upload_storage", "refresh_files", "remove_file"]) {
    assert.equal(
      normalizeDiagnosticAction(action),
      action,
      `storage renderer action ${action} must be in ALLOWED_DIAGNOSTIC_ACTIONS`,
    );
  }

  const buffer = new DiagnosticLogBuffer({ source: "renderer" });
  buffer.record({ category: "storage", action: "download_storage", code: "http_502", status: 502 });
  buffer.record({ category: "storage", action: "preview_storage", code: "request_timeout" });
  const exported = formatDiagnosticLogText({
    runtime: "desktop",
    appVersion: "0.3.16",
    platform: "darwin",
    arch: "arm64",
    entries: buffer.snapshot(),
  });
  assert.match(exported, /\[renderer\/storage\] download_storage \(http_502, HTTP 502\)/);
  assert.match(exported, /\[renderer\/storage\] preview_storage \(request_timeout\)/);

  const filesViewSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/files/FilesView.tsx"), "utf8");
  assert.match(filesViewSrc, /recordRendererError\("storage", "download_storage", error\)/);
  assert.match(filesViewSrc, /recordRendererError\("storage", "preview_storage", error\)/);
  assert.match(filesViewSrc, /data-file-error-retry=\{file\.fileId\}/);
  assert.match(filesViewSrc, /data-file-error-copy-debug-log=\{file\.fileId\}/);
  assert.match(filesViewSrc, /copySanitizedDebugLog\(/);
});

test("Workspace settings routing and single clear Agents primary CTA are wired cleanly", () => {
  const appSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/App.tsx"), "utf8");
  const settingsViewSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/settings/SettingsView.tsx"), "utf8");
  const agentsViewSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/agents/AgentsView.tsx"), "utf8");

  // Workspace settings focus wiring from workspace tile context menu -> SettingsView Workspace section.
  assert.match(appSrc, /openWorkspaceSettings:\s*\(workspaceId\)\s*=>\s*\{[\s\S]*setSettingsFocus/);
  assert.match(appSrc, /workspaceSettings=\{/);
  assert.match(settingsViewSrc, /data-settings-workspace=""/);
  assert.match(settingsViewSrc, /data-settings-workspace-name=""/);

  // Single primary CTA on Agents: "New local agent" + secondary "Add existing agent",
  // and no duplicate host-card "New agent" button on This Mac when there are no pending launches.
  assert.match(appSrc, /"New local agent"/);
  assert.match(appSrc, /Add existing agent/);
  assert.match(agentsViewSrc, /onLaunchAgentOnHost && \(!isLocal \|\| pendingCount > 0\)/);
  assert.match(appSrc, /renameActiveSettingsWorkspace\(/);
});

test("renameActiveSettingsWorkspace enforces live login, workspace, and viewGeneration before and after rename", async () => {
  let liveLoginId = "login-1";
  let liveWorkspaceId: string | null = "ws-a";
  let liveViewGen = 1;
  const calls: Array<{ workspaceId: string; name: string; expectedLoginId: string }> = [];

  const pinContext = () => {
    const capturedLogin = liveLoginId;
    const capturedWs = liveWorkspaceId;
    const capturedGen = liveViewGen;
    return {
      loginId: capturedLogin,
      userId: "user-1",
      workspaceId: capturedWs,
      viewGeneration: capturedGen,
      isCurrent: (wsId?: string | null) =>
        liveLoginId === capturedLogin &&
        liveViewGen === capturedGen &&
        (wsId === undefined || liveWorkspaceId === wsId),
    };
  };

  // Matching live context invokes controller rename with expectedLoginId.
  await renameActiveSettingsWorkspace({
    expected: { loginId: "login-1", workspaceId: "ws-a", viewGeneration: 1 },
    name: "Alpha Updated",
    pinContext,
    getActiveWorkspaceId: () => liveWorkspaceId,
    renameWorkspace: async (workspaceId, name, options) => {
      calls.push({ workspaceId, name, expectedLoginId: options.expectedLoginId });
    },
  });
  assert.deepEqual(calls, [
    { workspaceId: "ws-a", name: "Alpha Updated", expectedLoginId: "login-1" },
  ]);

  // Active workspace moved to ws-b before invoke -> rejects with StaleContextError without calling controller.
  liveWorkspaceId = "ws-b";
  liveViewGen = 2;
  await assert.rejects(
    () =>
      renameActiveSettingsWorkspace({
        expected: { loginId: "login-1", workspaceId: "ws-a", viewGeneration: 1 },
        name: "Stale Rename",
        pinContext,
        getActiveWorkspaceId: () => liveWorkspaceId,
        renameWorkspace: async (workspaceId, name, options) => {
          calls.push({ workspaceId, name, expectedLoginId: options.expectedLoginId });
        },
      }),
    StaleContextError,
  );
  assert.equal(calls.length, 1, "stale active workspace must never invoke renameWorkspace");

  // Same workspaceId but viewGeneration bumped -> rejects without calling controller.
  liveWorkspaceId = "ws-a";
  liveViewGen = 3;
  await assert.rejects(
    () =>
      renameActiveSettingsWorkspace({
        expected: { loginId: "login-1", workspaceId: "ws-a", viewGeneration: 1 },
        name: "Stale Gen Rename",
        pinContext,
        getActiveWorkspaceId: () => liveWorkspaceId,
        renameWorkspace: async (workspaceId, name, options) => {
          calls.push({ workspaceId, name, expectedLoginId: options.expectedLoginId });
        },
      }),
    StaleContextError,
  );
  assert.equal(calls.length, 1, "stale viewGeneration must never invoke renameWorkspace");

  // Context switches WHILE rename is in flight -> rejects with StaleContextError after await.
  await assert.rejects(
    () =>
      renameActiveSettingsWorkspace({
        expected: { loginId: "login-1", workspaceId: "ws-a", viewGeneration: 3 },
        name: "In Flight",
        pinContext,
        getActiveWorkspaceId: () => liveWorkspaceId,
        renameWorkspace: async (workspaceId, name, options) => {
          calls.push({ workspaceId, name, expectedLoginId: options.expectedLoginId });
          liveWorkspaceId = "ws-b";
          liveViewGen = 4;
        },
      }),
    StaleContextError,
  );
  assert.equal(calls.length, 2);
});

test("mounted SettingsView binds workspace draft, submit, and async rename feedback to login+workspace+viewGeneration", async (t) => {
  const workDir = mkdtempSync(join(tmpdir(), "cs-settings-ws-rename-"));
  t.after(() => {
    rmSync(workDir, { recursive: true, force: true });
  });

  const entryPath = join(workDir, "settings-rename-entry.tsx");
  writeFileSync(
    entryPath,
    `import React, { useState } from "react";
import { createRoot } from "react-dom/client";
import { KitProvider } from ${JSON.stringify(join(SHELL_ROOT, "apps/web/src/kit/index.ts"))};
import { AppUpdatesProvider } from ${JSON.stringify(join(SHELL_ROOT, "apps/web/src/shell/AppUpdatesContext.tsx"))};
import {
  SettingsView,
  renameActiveSettingsWorkspace,
} from ${JSON.stringify(join(SHELL_ROOT, "apps/web/src/settings/SettingsView.tsx"))};

type Deferred = {
  readonly workspaceId: string;
  readonly name: string;
  readonly expectedLoginId: string;
  readonly resolve: () => void;
  readonly reject: (err: Error) => void;
};

const account = {
  loginId: "login-1",
  userId: "user-1",
  label: "Owner",
  email: "owner@example.com",
  addedAt: "2026-01-01T00:00:00Z",
  lastUsedAt: "2026-01-01T00:00:00Z",
};

let liveState = {
  loginId: "login-1",
  workspaceId: "ws-a",
  viewGeneration: 1,
  workspaces: {
    "ws-a": {
      workspaceId: "ws-a",
      name: "Alpha",
      slug: "alpha",
      role: "owner" as const,
      archivedAt: null,
      createdAt: "2026-01-01T00:00:00Z",
    },
    "ws-b": {
      workspaceId: "ws-b",
      name: "Beta",
      slug: "beta",
      role: "owner" as const,
      archivedAt: null,
      createdAt: "2026-01-02T00:00:00Z",
    },
  } as Record<string, any>,
};

const pendingRenames: Deferred[] = [];
const renameCalls: Array<{ workspaceId: string; name: string; expectedLoginId: string }> = [];
let rerenderHarness: (() => void) | null = null;

function pinContext() {
  const capturedLogin = liveState.loginId;
  const capturedWs = liveState.workspaceId;
  const capturedGen = liveState.viewGeneration;
  return {
    loginId: capturedLogin,
    userId: "user-1",
    workspaceId: capturedWs,
    viewGeneration: capturedGen,
    isCurrent: (wsId?: string | null) =>
      liveState.loginId === capturedLogin &&
      liveState.viewGeneration === capturedGen &&
      (wsId === undefined || liveState.workspaceId === wsId),
  };
}

function Harness() {
  const [, setTick] = useState(0);
  rerenderHarness = () => setTick((n) => n + 1);
  const activeWs = liveState.workspaces[liveState.workspaceId];
  return (
    <KitProvider>
      <AppUpdatesProvider bridgeOverride={null}>
        <SettingsView
          key={liveState.loginId}
          accounts={[account]}
          activeAccount={account}
          onSignOutAll={async () => {}}
          workspaceSettings={{
            loginId: liveState.loginId,
            viewGeneration: liveState.viewGeneration,
            workspace: activeWs,
            canRename: true,
            onRename: (name, expected) =>
              renameActiveSettingsWorkspace({
                expected,
                name,
                pinContext,
                getActiveWorkspaceId: () => liveState.workspaceId,
                renameWorkspace: (workspaceId, nextName, options) =>
                  new Promise<void>((resolve, reject) => {
                    renameCalls.push({
                      workspaceId,
                      name: nextName,
                      expectedLoginId: options.expectedLoginId,
                    });
                    pendingRenames.push({
                      workspaceId,
                      name: nextName,
                      expectedLoginId: options.expectedLoginId,
                      resolve: () => {
                        liveState.workspaces[workspaceId] = {
                          ...liveState.workspaces[workspaceId],
                          name: nextName,
                        };
                        rerenderHarness?.();
                        resolve();
                      },
                      reject: (err: Error) => {
                        reject(err);
                      },
                    });
                  }),
              }),
          }}
        />
      </AppUpdatesProvider>
    </KitProvider>
  );
}

(window as any).__switchWorkspace = (workspaceId: string) => {
  liveState = {
    ...liveState,
    workspaceId,
    viewGeneration: liveState.viewGeneration + 1,
  };
  rerenderHarness?.();
};
(window as any).__resolvePending = (index: number) => {
  pendingRenames[index]?.resolve();
};
(window as any).__rejectPending = (index: number, message: string) => {
  pendingRenames[index]?.reject(new Error(message));
};
(window as any).__getCalls = () => renameCalls;

createRoot(document.getElementById("root")!).render(<Harness />);
`,
  );

  const mirrorRoot = resolve(SHELL_ROOT, "apps/web/upstream/src");
  const generatedRoot = resolve(SHELL_ROOT, "apps/web/src/upstream-generated");
  const shimRoot = resolve(SHELL_ROOT, "apps/web/src/upstream-shims");
  const probeOverlay = (base: string): string | null => {
    for (const ext of ["", ".ts", ".tsx", "/index.ts", "/index.tsx"]) {
      const candidate = base + ext;
      if (existsSync(candidate) && statSync(candidate).isFile()) return candidate;
    }
    return null;
  };
  const inside = (file: string, dir: string) => file.startsWith(dir + sep);

  const bundlePath = join(workDir, "settings-rename-bundle.js");
  await esbuild({
    entryPoints: [entryPath],
    bundle: true,
    format: "esm",
    platform: "browser",
    outfile: bundlePath,
    jsx: "automatic",
    tsconfig: join(SHELL_ROOT, "apps/web/tsconfig.json"),
    nodePaths: [
      join(SHELL_ROOT, "apps/web/node_modules"),
      join(SHELL_ROOT, "node_modules"),
    ],
    plugins: [
      {
        name: "commonswarm-upstream-overlay-test",
        setup(build) {
          build.onResolve({ filter: /\?worker$/ }, (args) => ({
            path: args.path,
            namespace: "vite-worker-stub",
          }));
          build.onLoad({ filter: /.*/, namespace: "vite-worker-stub" }, () => ({
            contents: "export default class WorkerStub { terminate() {} }",
            loader: "js",
          }));
          build.onResolve({ filter: /.*/ }, (args) => {
            if (args.path === "gt-react") {
              return { path: resolve(SHELL_ROOT, "apps/web/src/upstream-shims/_modules/gt-react.tsx") };
            }
            let overlayPath: string | null = null;
            if (args.path.startsWith("~/")) {
              overlayPath = args.path.slice(2);
            } else if (args.path.startsWith(".") && args.importer) {
              const owner = [mirrorRoot, generatedRoot, shimRoot].find((dir) => inside(args.importer, dir));
              if (owner) {
                const rel = relative(owner, resolve(dirname(args.importer), args.path));
                if (!rel.startsWith("..")) overlayPath = rel;
              }
            }
            if (overlayPath === null) return null;
            const resolved =
              probeOverlay(join(shimRoot, overlayPath)) ??
              probeOverlay(join(generatedRoot, overlayPath)) ??
              probeOverlay(join(mirrorRoot, overlayPath));
            return resolved ? { path: resolved } : null;
          });
        },
      },
    ],
    define: { "process.env.NODE_ENV": '"test"' },
  });

  const browser = await chromium.launch({ headless: true });
  t.after(async () => {
    await browser.close();
  });
  const page = await browser.newPage();
  const pageErrors: string[] = [];
  const consoleErrors: string[] = [];
  page.on("pageerror", (err) => pageErrors.push(err.message));
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });

  await page.setContent(`<!doctype html><html><body><div id="root"></div></body></html>`);
  await page.addScriptTag({ path: bundlePath, type: "module" });

  const nameInput = page.locator("[data-settings-workspace-name]");
  const saveButton = page.locator("[data-settings-workspace-save]");
  try {
    await nameInput.waitFor({ state: "visible", timeout: 5_000 });
  } catch (err) {
    throw new Error(
      `SettingsView did not render: pageErrors=${JSON.stringify(pageErrors)} consoleErrors=${JSON.stringify(consoleErrors)} rootHtml=${await page.locator("#root").innerHTML()}`,
      { cause: err },
    );
  }
  assert.equal(await nameInput.inputValue(), "Alpha");

  // 1. Draft in Workspace A -> switch to Workspace B -> input immediately shows "Beta", no stale draft carryover.
  await nameInput.fill("Alpha Draft");
  assert.equal(await nameInput.inputValue(), "Alpha Draft");
  await page.evaluate(() => (window as any).__switchWorkspace("ws-b"));
  await page.waitForFunction(
    () => (document.querySelector("[data-settings-workspace-name]") as HTMLInputElement | null)?.value === "Beta",
  );
  assert.equal(await saveButton.isDisabled(), true, "Save must be disabled when Workspace B is unchanged");

  // Switching back to Workspace A (new viewGeneration) must NOT resurrect the stale draft.
  await page.evaluate(() => (window as any).__switchWorkspace("ws-a"));
  await page.waitForFunction(
    () => (document.querySelector("[data-settings-workspace-name]") as HTMLInputElement | null)?.value === "Alpha",
  );

  // 2. Submit rename on Workspace A, switch to Workspace B while pending, then resolve Workspace A's promise.
  await nameInput.fill("Alpha Renamed");
  await saveButton.click();
  await page.waitForFunction(() => (window as any).__getCalls().length === 1);
  assert.equal(await saveButton.textContent(), "Saving…");

  await page.evaluate(() => (window as any).__switchWorkspace("ws-b"));
  await page.waitForFunction(
    () => (document.querySelector("[data-settings-workspace-name]") as HTMLInputElement | null)?.value === "Beta",
  );
  assert.equal(await nameInput.isDisabled(), false, "Workspace B input must not be blocked by Workspace A's pending rename");
  assert.equal(await saveButton.textContent(), "Save", "Workspace B button must not show Saving for Workspace A");

  // Late resolve of Workspace A must NOT show "Saved" on Workspace B.
  await page.evaluate(() => (window as any).__resolvePending(0));
  await page.waitForTimeout(50);
  assert.equal(await page.locator("[data-settings-workspace-saved]").count(), 0);
  assert.equal(await page.locator('[data-settings-workspace] [data-slot="settings-error"]').count(), 0);
  assert.equal(await nameInput.inputValue(), "Beta");

  // 3. Submit rename on Workspace B, switch to Workspace A while pending, then reject Workspace B's promise.
  await nameInput.fill("Beta Renamed");
  await saveButton.click();
  await page.waitForFunction(() => (window as any).__getCalls().length === 2);

  await page.evaluate(() => (window as any).__switchWorkspace("ws-a"));
  await page.waitForFunction(
    () => (document.querySelector("[data-settings-workspace-name]") as HTMLInputElement | null)?.value === "Alpha Renamed",
  );

  await page.evaluate(() => (window as any).__rejectPending(1, "Backend exploded"));
  await page.waitForTimeout(50);
  assert.equal(
    await page.locator('[data-settings-workspace] [data-slot="settings-error"]').count(),
    0,
    "late rejection from Workspace B must not leak error alert onto Workspace A",
  );

  // 4. In-context rename on Workspace A resolves cleanly and shows Saved, which clears on switch to Workspace B.
  await nameInput.fill("Alpha Final");
  await saveButton.click();
  await page.waitForFunction(() => (window as any).__getCalls().length === 3);
  await page.evaluate(() => (window as any).__resolvePending(2));
  await page.locator("[data-settings-workspace-saved]").waitFor({ state: "visible" });
  assert.equal(await nameInput.inputValue(), "Alpha Final");

  await page.evaluate(() => (window as any).__switchWorkspace("ws-b"));
  await page.waitForFunction(
    () => (document.querySelector("[data-settings-workspace-name]") as HTMLInputElement | null)?.value === "Beta",
  );
  assert.equal(await page.locator("[data-settings-workspace-saved]").count(), 0);

  const recordedCalls = await page.evaluate(() => (window as any).__getCalls());
  assert.deepEqual(recordedCalls, [
    { workspaceId: "ws-a", name: "Alpha Renamed", expectedLoginId: "login-1" },
    { workspaceId: "ws-b", name: "Beta Renamed", expectedLoginId: "login-1" },
    { workspaceId: "ws-a", name: "Alpha Final", expectedLoginId: "login-1" },
  ]);
  assert.deepEqual(pageErrors, [], "no uncaught page errors during mounted SettingsView test");
});
