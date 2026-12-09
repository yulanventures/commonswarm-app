/**
 * Desktop 0.3.20 fixes, mounted in a real browser:
 * - the thread switcher says whether its list is loading, failed or answered
 * - a failed run's banner shows the engine's reason and resends the last owner turn
 * - an MCP failure links to its own connector in Settings, or offers a copy when there is none
 */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import test, { type TestContext } from "node:test";
import { build as esbuild } from "esbuild";
import { chromium, type Page } from "playwright-core";

const SHELL_ROOT = join(import.meta.dirname, "..");
const src = (path: string) => JSON.stringify(join(SHELL_ROOT, path));

/** Bundle one entry with the web app's upstream overlay and open it in a headless page. */
async function mount(t: TestContext, entrySource: string): Promise<{ page: Page; pageErrors: string[] }> {
  const workDir = mkdtempSync(join(tmpdir(), "cs-0320-mounted-"));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));
  const entryPath = join(workDir, "entry.tsx");
  writeFileSync(entryPath, entrySource, "utf8");

  const mirrorRoot = resolve(SHELL_ROOT, "apps/web/upstream/src");
  const generatedRoot = resolve(SHELL_ROOT, "apps/web/src/upstream-generated");
  const shimRoot = resolve(SHELL_ROOT, "apps/web/src/upstream-shims");
  const shippingRoot = resolve(SHELL_ROOT, "apps/web/src/shipping-overlay");
  const shippingSource = resolve(SHELL_ROOT, "apps/web/src/upstream-shipping");
  const overlayRoots = [shippingRoot, shimRoot, generatedRoot, shippingSource, mirrorRoot];
  const probeOverlay = (base: string): string | null => {
    for (const ext of ["", ".ts", ".tsx", "/index.ts", "/index.tsx"]) {
      const candidate = base + ext;
      if (existsSync(candidate) && statSync(candidate).isFile()) return candidate;
    }
    return null;
  };
  const inside = (file: string, dir: string) => file.startsWith(dir + sep);

  const bundlePath = join(workDir, "bundle.js");
  await esbuild({
    entryPoints: [entryPath],
    bundle: true,
    format: "esm",
    platform: "browser",
    outfile: bundlePath,
    jsx: "automatic",
    tsconfig: join(SHELL_ROOT, "apps/web/tsconfig.json"),
    nodePaths: [join(SHELL_ROOT, "apps/web/node_modules"), join(SHELL_ROOT, "node_modules")],
    plugins: [
      {
        name: "commonswarm-upstream-overlay-test",
        setup(build) {
          build.onResolve({ filter: /\?worker$/ }, (args) => ({ path: args.path, namespace: "vite-worker-stub" }));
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
              const owner = overlayRoots.find((dir) => inside(args.importer, dir));
              if (owner) {
                const rel = relative(owner, resolve(dirname(args.importer), args.path));
                if (!rel.startsWith("..")) overlayPath = rel;
              }
            }
            if (overlayPath === null) return null;
            for (const dir of overlayRoots) {
              const resolved = probeOverlay(join(dir, overlayPath));
              if (resolved) return { path: resolved };
            }
            return null;
          });
        },
      },
    ],
    define: { "process.env.NODE_ENV": '"test"' },
  });

  const browser = await chromium.launch({ headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1100, height: 700 } });
  const pageErrors: string[] = [];
  page.on("pageerror", (err) => pageErrors.push(err.message));
  await page.setContent(`<!doctype html><html><body><div id="root"></div></body></html>`);
  await page.addScriptTag({ path: bundlePath, type: "module" });
  await page.waitForSelector("[data-mounted]");
  return { page, pageErrors };
}

const REASON = "Workspace preparation failed: worktree path is not a git repository.";

test("mounted thread view: the switcher is honest about its list, and a failed run shows the engine's reason with Retry", async (t) => {
  const { page, pageErrors } = await mount(
    t,
    `
    import React from "react";
    import { createRoot } from "react-dom/client";
    import { AgentThreadView } from ${src("apps/web/src/agent-dm/AgentThreadView.tsx")};

    const device = {
      deviceId: "33333333-3333-4333-8333-333333333333",
      deviceGeneration: 1,
      ownerUserId: "22222222-2222-4222-8222-222222222222",
      label: "Studio Mac",
      identityPubEd25519: "ed25519-pub",
      secretBoxPubX25519: "x25519-pub",
      secretBoxPubSig: "sig",
      controlKeyEpoch: 1,
      lastSeenAt: "2026-12-08T10:00:00.000Z",
      revokedAt: null,
    };
    const binding = {
      bindingId: "44444444-4444-4444-8444-444444444444",
      bindingEpoch: 1,
      principalId: "55555555-5555-4555-8555-555555555555",
      primaryWorkspaceId: "11111111-1111-4111-8111-111111111111",
      ownerUserId: device.ownerUserId,
      deviceId: device.deviceId,
      deviceGeneration: 1,
      inboundPolicy: "owner_only",
      engineProjectId: "proj-1",
      engineThreadId: "th-inbox",
      inboxThreadId: "th-inbox",
      wakeThreadMode: "inbox",
      revokedAt: null,
    };
    const empty = {
      items: [], toolActivities: [], diffHunks: [], pendingApprovals: [], pendingUserInputs: [], pendingSecrets: [],
      queuedTurns: [], offlineQueue: [], subagents: [], linkedPrs: [], hasMoreOnHost: false,
    };
    const model = { provider: "codex", model: "gpt-5.4", runtimeMode: "approval-required" };
    const inboxState = {
      mode: "live_owner", fallbackReason: null, binding, device, connected: true, hostOnline: true,
      lastSeenAt: device.lastSeenAt, clockSkewMs: 0, engineSeq: 1, activeRunId: null, runState: "ready",
      modelSelection: model, ...empty, lastError: null, activeThreadId: "th-inbox", nativeThreadSessionAvailable: false,
    };
    const ok = async () => ({ commandId: "cmd", ok: true });
    const store = {
      subscribe: () => () => {},
      getSnapshot: () => inboxState,
      sendTurn: ok, steerTurn: ok, interruptTurn: ok, cancelQueuedTurn: ok, editQueuedTurn: ok,
      promoteQueuedTurnToSteer: ok, switchProvider: ok, respondApproval: ok, respondUserInput: ok,
      respondSecretRequest: ok, renameThread: ok, pinThread: ok, settleThread: ok, archiveThread: ok,
      loadFullHistory: async () => false, fetchTurnItemBody: async () => null,
    };

    let shell = {
      device, mode: "connecting", connected: false, hostOnline: false, lastSeenAt: null, clockSkewMs: 0,
      shellSequence: 0, shellSnapshot: null, projects: [], threads: [], schedules: [], schedulesTimeZone: null,
      schedulesLoaded: false, activeThreadId: null, activeThreadSeq: 0, activeThreadProjection: null,
      activeRunId: null, runState: "offline", modelSelection: null, ...empty, lastError: null,
    };
    const listeners = new Set();
    const setShell = (patch) => {
      shell = { ...shell, ...patch };
      for (const listener of listeners) listener();
    };
    const harness = { connects: 0, sent: [], view: null, setShell, failSend: null };
    window.harness = harness;
    const hostShellStore = {
      subscribe: (listener) => {
        listeners.add(listener);
        return () => listeners.delete(listener);
      },
      getSnapshot: () => shell,
      getSelectionGeneration: () => 1,
      getRelayClient: () => ({ getState: () => "connected" }),
      connect: async () => {
        harness.connects += 1;
        return shell;
      },
      selectThread: async (threadId) => setShell({ activeThreadId: threadId }),
      sendTurn: async (text, opts) => {
        if (harness.failSend) throw new Error(harness.failSend);
        harness.sent.push({ text, opts });
        return { commandId: "cmd-retry", queuedOffline: false };
      },
      toAgentThreadStateView: () => harness.view ?? { ...inboxState, mode: "connecting", activeThreadId: shell.activeThreadId },
    };

    createRoot(document.getElementById("root")).render(
      <div data-mounted="">
        <AgentThreadView
          store={store}
          hostShellStore={hostShellStore}
          agent={{ principalId: binding.principalId, name: "Scout", ownerUserId: device.ownerUserId, transport: "local", model: null }}
          device={device}
          hostSasFingerprint="aa:bb:cc:dd"
          hasLocalControlKey
          brainTopics={[]}
          onOpenBrainTopic={() => {}}
          asyncFallback={<div />}
        />
      </div>,
    );
    `,
  );
  type Harness = {
    connects: number;
    sent: Array<{ text: string; opts: Record<string, unknown> }>;
    view: unknown;
    failSend: string | null;
    setShell(patch: Record<string, unknown>): void;
  };
  const setShell = (patch: Record<string, unknown>) =>
    page.evaluate((next) => (window as unknown as { harness: Harness }).harness.setShell(next), patch);
  const read = <K extends "connects" | "sent">(key: K) =>
    page.evaluate((name) => (window as unknown as { harness: Harness }).harness[name], key) as Promise<Harness[K]>;
  const rows = () => page.locator('[data-slot="agent-thread-switcher-row"]');
  const rowTitles = () => rows().locator('[data-slot="agent-thread-switcher-title"]').allInnerTexts();
  const summary = (overrides: Record<string, unknown>) => ({
    threadId: "th-inbox", projectId: "proj-1", title: "Inbox", kind: "inbox", runState: "ready", activeRunId: null,
    branch: null, worktreePath: null, parentThreadId: null, rootThreadId: null, hasPendingRequest: false, pinned: false,
    updatedAt: "2026-12-08T10:00:00.000Z", createdAt: "2026-12-08T09:00:00.000Z", isInbox: true,
    boundBindingId: null, boundPrincipalId: null, modelSelection: null, ...overrides,
  });

  // 1. The host has not answered: Inbox, and one disabled row that says so.
  await page.locator('[data-thread-switcher-trigger=""]').click();
  await page.waitForSelector('[data-slot="agent-thread-switcher-menu"]');
  assert.deepEqual(await rowTitles(), ["Scout", "Loading threads"]);
  const loading = page.locator('[data-thread-switcher-loading=""]');
  assert.equal(await loading.isDisabled(), true);
  assert.equal(await page.locator('[data-thread-switcher-failed=""]').count(), 0);

  // 2. The shell store holds an error: it says the list did not load, and Retry reconnects.
  await setShell({ mode: "offline_bound", lastError: { code: "relay_unreachable", message: "Relay unreachable." } });
  await page.waitForSelector('[data-thread-switcher-failed=""]');
  assert.equal(await loading.count(), 0);
  const failed = page.locator('[data-thread-switcher-failed=""]');
  assert.equal(await failed.locator('[data-slot="agent-thread-switcher-title"]').innerText(), "Could not load threads");
  assert.equal(await failed.locator('[data-thread-switcher-retry=""]').innerText(), "Retry");
  assert.equal(await read("connects"), 0);
  await page.locator('[data-thread-switcher-retry=""]').click();
  assert.equal(await read("connects"), 1);
  assert.equal(await rows().count(), 1, "Inbox is still the only thread row");

  // 3. An answered, empty list is Inbox alone, with neither status row.
  await setShell({ mode: "live_owner", connected: true, hostOnline: true, lastError: null, shellSnapshot: { snapshotSequence: 1, projects: [], threads: [] } });
  await page.waitForSelector('[data-thread-switcher-failed=""]', { state: "detached" });
  assert.equal(await loading.count(), 0);
  assert.equal(await rows().count(), 1);

  // 4. Thread B's run failed. Its view carries the engine's reason; the pill still says Error.
  const failedView = {
    mode: "live_owner", fallbackReason: null, connected: true, hostOnline: true, clockSkewMs: 0, engineSeq: 2,
    activeRunId: null, runState: "error", modelSelection: { provider: "codex", model: "gpt-5.4", runtimeMode: "approval-required" },
    items: [{ itemId: "i-1", role: "owner", text: "Fix the build", createdAt: "2026-12-08T10:01:00.000Z" }],
    toolActivities: [], diffHunks: [], pendingApprovals: [], pendingUserInputs: [], pendingSecrets: [], queuedTurns: [],
    offlineQueue: [], subagents: [], linkedPrs: [], hasMoreOnHost: false,
    lastError: { code: "worktree_not_git", message: REASON }, activeThreadId: "th-b", nativeProjection: null,
  };
  // The view is read when the shell state changes, so it is set first and the shell state after.
  const setView = (view: Record<string, unknown>, shellPatch: Record<string, unknown> = {}) =>
    page.evaluate(
      ([next, patch]) => {
        const harness = (window as unknown as { harness: Harness }).harness;
        harness.view = { binding: null, device: null, lastSeenAt: null, ...next };
        harness.setShell(patch!);
      },
      [view, shellPatch],
    );
  await setView(failedView, {
    threads: [
      summary({}),
      summary({ threadId: "th-b", title: "Thread B", kind: "thread", runState: "error", isInbox: false, lastError: REASON, lastErrorCode: "worktree_not_git" }),
    ],
  });
  assert.deepEqual(await rowTitles(), ["Inbox", "Thread B"]);
  await page.locator('[data-thread-id="th-b"]').click();
  await page.waitForSelector('[data-slot="agent-dm"][data-run-state="error"]');
  // The stub view has no binding, so sending is not live yet: the reason shows, Retry does not.
  const banner = page.locator('[data-slot="agent-error-banner"]').filter({ hasText: "Workspace preparation failed" });
  assert.equal((await banner.innerText()).trim(), REASON);
  assert.equal(await page.locator('[data-retry-failed-turn=""]').count(), 0, "no Retry while the thread cannot be sent to");

  // 5. Live: Retry resends the last owner turn to this thread, with the thread's runtime mode.
  const binding = { bindingId: "44444444-4444-4444-8444-444444444444", bindingEpoch: 1 };
  await setView({ ...failedView, binding });
  await page.waitForSelector('[data-retry-failed-turn=""]');
  assert.equal(await banner.locator("span").innerText(), REASON);
  assert.equal(await banner.locator('[data-retry-failed-turn=""]').innerText(), "Retry");
  assert.equal(await page.locator('[data-slot="agent-dm-bar-meta"]').getByText("Error", { exact: true }).count(), 1);
  await page.locator('[data-retry-failed-turn=""]').click();
  await page.waitForFunction(() => (window as unknown as { harness: Harness }).harness.sent.length === 1);
  assert.deepEqual(await read("sent"), [{ text: "Fix the build", opts: { runtimeMode: "approval-required", threadId: "th-b" } }]);

  // 6. A resend that is refused says why, and sends nothing more.
  await page.evaluate(() => {
    (window as unknown as { harness: Harness }).harness.failSend = "Host refused the turn.";
  });
  await page.locator('[data-retry-failed-turn=""]').click();
  await page.getByText("Host refused the turn.").waitFor();
  assert.equal((await read("sent")).length, 1);

  // 7. Once the agent has replied after the last owner turn there is nothing safe to resend.
  await setView({
    ...failedView,
    binding,
    items: [...failedView.items, { itemId: "i-2", role: "agent", text: "Working on it", createdAt: "2026-12-08T10:02:00.000Z" }],
  });
  await page.waitForSelector('[data-retry-failed-turn=""]', { state: "detached" });
  assert.equal((await banner.innerText()).trim(), REASON, "the reason stays");

  assert.deepEqual(pageErrors, [], `unexpected browser page errors: ${pageErrors.join("; ")}`);
});

test("mounted timeline and Settings: a built-in MCP server offers Copy details, a connector opens its own row", async (t) => {
  const { page, pageErrors } = await mount(
    t,
    `
    import React, { useState } from "react";
    import { createRoot } from "react-dom/client";
    import { ThreadTimeline } from ${src("apps/web/src/agent-dm/native/ThreadTimeline.tsx")};
    import { ConnectorsSection } from ${src("apps/web/src/settings/ConnectorsSection.tsx")};

    const notice = (id, ordinal, title, message) => ({
      id, type: "system_notice", threadId: "thread-1", runId: null, attemptId: null, providerThreadId: null,
      providerTurnId: null, nativeItemRef: null, parentItemId: null, ordinal, status: "completed", title, message,
      level: "warning", startedAt: null, completedAt: null, updatedAt: "2026-12-08T10:00:00.000Z",
    });
    const projection = {
      thread: { id: "thread-1" }, runs: [], attempts: [], checkpointScopes: [], messages: [], visibleTurnItems: [],
      turnItems: [
        notice("mcp-1", 1, "MCP server t3-code-direct failed to start", "Failed to spawn local MCP process."),
        notice("mcp-2", 2, "MCP server linear failed to start", "Sign in required."),
        notice("mcp-3", 3, "MCP server failed to start", "No server name was given."),
        notice("mcp-4", 4, "MCP server sentry failed to start", "Connection refused."),
      ],
    };
    const connector = (connectorId, name, label) => ({
      connectorId, name, label, transport: "https", endpointUrl: "https://" + name + ".example/mcp",
      enabled: true, authenticated: true, scopes: [], tools: [],
    });
    const noop = async () => {};

    function Harness() {
      const [focus, setFocus] = useState(null);
      const [connectors, setConnectors] = useState([
        connector("conn-github-1", "github", "GitHub"),
        connector("conn-linear-1", "linear", "Linear"),
      ]);
      window.harness = {
        addSentry: () => setConnectors((current) => [...current, connector("conn-sentry-1", "sentry", "Sentry")]),
        toggleGithub: () => setConnectors((current) => current.map((row) => (row.name === "github" ? { ...row, enabled: !row.enabled } : row))),
      };
      return (
        <div data-mounted="">
          <section data-testid="timeline">
            <ThreadTimeline
              projection={projection}
              agent="Scout"
              readOutput={async () => ""}
              renderText={(text) => <span>{text}</span>}
              openDiff={() => {}}
              onOpenConnector={(connector) => setFocus((current) => ({ connector, nonce: (current?.nonce ?? 0) + 1 }))}
            />
          </section>
          <button type="button" data-testid="elsewhere">Elsewhere</button>
          <div data-testid="spacer" />
          <ConnectorsSection
            connectors={connectors}
            isLocalDesktopOwner
            focus={focus}
            onAddPreset={noop}
            onAddCustom={noop}
            onToggleConnector={noop}
            onStartSignIn={noop}
            onRevokeSignIn={noop}
            onRemoveConnector={noop}
            onSetToolGrant={noop}
          />
        </div>
      );
    }

    document.head.appendChild(document.createElement("style")).textContent = '[data-testid="spacer"] { height: 2400px; }';
    createRoot(document.getElementById("root")).render(<Harness />);
    `,
  );
  // A string, so the test runner's function wrappers are not sent into the page.
  await page.evaluate(`
    window.copied = [];
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: async (text) => { window.copied.push(text); } },
    });
  `);
  const expand = (title: string) => page.getByRole("button", { name: title, exact: false }).first().click();
  const timeline = page.locator('[data-testid="timeline"]');
  const focusedTestId = () => page.evaluate(() => (document.activeElement as HTMLElement | null)?.dataset.testid ?? null);
  const nextPaint = () => page.evaluate(() => new Promise<void>((done) => requestAnimationFrame(() => requestAnimationFrame(() => done()))));
  const inView = (selector: string) =>
    page.evaluate((sel) => {
      const rect = document.querySelector(sel)!.getBoundingClientRect();
      return rect.top >= 0 && rect.bottom <= window.innerHeight;
    }, selector);

  // 1. A built-in engine server is not a connector: no link, and the reason can be copied.
  await expand("MCP server t3-code-direct failed to start");
  await page.waitForSelector('[data-copy-mcp-failure=""]');
  assert.equal(await timeline.locator("[data-open-connector]").count(), 0);
  assert.equal(await page.locator('[data-copy-mcp-failure=""]').first().innerText(), "Copy details");
  await page.locator('[data-copy-mcp-failure=""]').first().click();
  await page.getByText("Copied").waitFor();
  assert.deepEqual(
    await page.evaluate(() => (window as unknown as { copied: string[] }).copied),
    ["MCP server t3-code-direct failed to start\nFailed to spawn local MCP process."],
  );

  // 2. A failure that names no server has nowhere to link to either.
  await expand("MCP server failed to start");
  await page.waitForFunction(() => document.querySelectorAll('[data-copy-mcp-failure=""]').length === 2);
  assert.equal(await timeline.locator("[data-open-connector]").count(), 0);

  // 3. A workspace connector links to its own row: scrolled into view and focused.
  await expand("MCP server linear failed to start");
  const openLinear = page.locator('[data-open-connector="linear"]');
  assert.equal(await openLinear.innerText(), "Open linear");
  assert.equal(await inView('[data-connector-id="conn-linear-1"]'), false, "the row starts far down the page");
  await openLinear.click();
  await page.waitForFunction(() => (document.activeElement as HTMLElement | null)?.dataset.connectorId === "conn-linear-1");
  assert.equal(await inView('[data-connector-id="conn-linear-1"]'), true);

  // 4. A later change to the list does not take focus back to it.
  await page.locator('[data-testid="elsewhere"]').focus();
  await page.evaluate(() => (window as unknown as { harness: { toggleGithub(): void } }).harness.toggleGithub());
  await nextPaint();
  assert.equal(await focusedTestId(), "elsewhere", "focus stayed where the person put it");

  // 5. A connector that is not in the list lands on the Connectors heading, and on its row once it is listed.
  await expand("MCP server sentry failed to start");
  await page.locator('[data-open-connector="sentry"]').click();
  await page.waitForFunction(() => document.activeElement?.tagName === "H3");
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.startsWith("Connectors")), true);
  assert.equal(await inView('[data-slot="settings-heading"]'), true);
  await page.evaluate(() => (window as unknown as { harness: { addSentry(): void } }).harness.addSentry());
  await page.waitForFunction(() => (document.activeElement as HTMLElement | null)?.dataset.connectorId === "conn-sentry-1");

  // 6. Nothing on the page points at Settings in general any more.
  const text = await timeline.innerText();
  assert.doesNotMatch(text, /Open Connectors/);
  assert.doesNotMatch(text, /Check MCP servers/);
  assert.deepEqual(pageErrors, [], `unexpected browser page errors: ${pageErrors.join("; ")}`);
});
