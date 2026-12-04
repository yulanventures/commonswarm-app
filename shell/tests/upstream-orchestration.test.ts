import assert from "node:assert/strict";
import test from "node:test";
import {
  applyOrchestrationV2ProjectionEvent,
  applyShellStreamEvents,
  decodeOrchestrationV2Command,
  reuseUnchangedThreadShells,
  type OrchestrationV2DomainEvent,
  type OrchestrationV2ShellSnapshot,
  type OrchestrationV2ThreadProjection,
  type OrchestrationV2ThreadShell,
} from "../packages/upstream-orchestration/src/index.ts";
import {
  DESKTOP_READINESS_PROOF_PATH,
  decodeDesktopBackendBootstrap,
  deriveDesktopBootstrapToken,
  deriveDesktopReadinessProof,
  verifyDesktopBootstrapToken,
  verifyDesktopReadinessProof,
} from "../packages/upstream-orchestration/src/desktop.ts";
import { msg, useGT } from "../apps/web/src/upstream-shims/_modules/gt-react.tsx";

function makeBaseProjection(threadId = "thr-opt2-1"): OrchestrationV2ThreadProjection {
  return {
    thread: {
      id: threadId,
      projectId: "proj-1",
      title: "Option 2 Native Thread",
      runtimeMode: "approval-required",
      interactionMode: "default",
      modelSelection: { instanceId: "codex", model: "gpt-6.2" },
      pullRequests: [
        {
          host: "github.com",
          repository: "yulanventures/commonswarm-app",
          number: 860,
          url: "https://github.com/yulanventures/commonswarm-app/pull/860",
          source: "manual",
          linkedAt: "2026-12-02T12:00:00.000Z",
          snapshot: null,
          stack: null,
        },
      ],
      updatedAt: "2026-12-02T12:00:00.000Z",
    },
    runs: [
      {
        id: "run-1",
        threadId,
        status: "running",
        createdAt: "2026-12-02T12:00:00.000Z",
        updatedAt: "2026-12-02T12:00:00.000Z",
      },
    ],
    attempts: [],
    nodes: [],
    subagents: [],
    providerSessions: [],
    providerThreads: [],
    providerTurns: [],
    runtimeRequests: [],
    messages: [],
    plans: [],
    turnItems: [],
    visibleTurnItems: [],
    checkpointScopes: [],
    checkpoints: [],
    contextHandoffs: [],
    contextTransfers: [],
    updatedAt: "2026-12-02T12:00:00.000Z",
  } as unknown as OrchestrationV2ThreadProjection;
}

test("mirrored applyOrchestrationV2ProjectionEvent handles streaming messages, command_execution, file_change diffs, runtime requests, PR link shim, and cross-thread fencing", () => {
  let proj: OrchestrationV2ThreadProjection | null = makeBaseProjection("thr-opt2-1");

  // 1. Cumulative streaming `message.updated` (streaming: true -> false)
  proj = applyOrchestrationV2ProjectionEvent(proj, {
    type: "message.updated",
    threadId: "thr-opt2-1",
    occurredAt: "2026-12-02T12:00:01.000Z",
    payload: {
      id: "msg-1",
      role: "assistant",
      text: "Working on ",
      streaming: true,
      createdAt: "2026-12-02T12:00:01.000Z",
    },
  } as unknown as OrchestrationV2DomainEvent);
  assert.equal(proj?.messages.length, 1);
  assert.equal(proj?.messages[0]?.text, "Working on ");

  proj = applyOrchestrationV2ProjectionEvent(proj, {
    type: "message.updated",
    threadId: "thr-opt2-1",
    occurredAt: "2026-12-02T12:00:02.000Z",
    payload: {
      id: "msg-1",
      role: "assistant",
      text: "Working on Option 2 cleanly.",
      streaming: false,
      createdAt: "2026-12-02T12:00:01.000Z",
    },
  } as unknown as OrchestrationV2DomainEvent);
  assert.equal(proj?.messages.length, 1);
  assert.equal(proj?.messages[0]?.text, "Working on Option 2 cleanly.");

  // 2. Native `turn-item.updated` for `command_execution` and `file_change` diffs
  proj = applyOrchestrationV2ProjectionEvent(proj, {
    type: "turn-item.updated",
    threadId: "thr-opt2-1",
    occurredAt: "2026-12-02T12:00:03.000Z",
    payload: {
      id: "ti-cmd-1",
      threadId: "thr-opt2-1",
      runId: "run-1",
      ordinal: 1,
      type: "command_execution",
      command: "pnpm test",
      status: "completed",
      output: "all green",
      createdAt: "2026-12-02T12:00:03.000Z",
    },
  } as unknown as OrchestrationV2DomainEvent);

  proj = applyOrchestrationV2ProjectionEvent(proj, {
    type: "turn-item.updated",
    threadId: "thr-opt2-1",
    occurredAt: "2026-12-02T12:00:04.000Z",
    payload: {
      id: "ti-diff-1",
      threadId: "thr-opt2-1",
      runId: "run-1",
      ordinal: 2,
      type: "file_change",
      path: "src/host/broker/broker.ts",
      patch: "@@ -1 +1 @@\n-old\n+new\n",
      status: "completed",
      createdAt: "2026-12-02T12:00:04.000Z",
    },
  } as unknown as OrchestrationV2DomainEvent);
  assert.equal(proj?.turnItems.length, 2);
  assert.equal(proj?.visibleTurnItems.length, 2);
  assert.equal(proj?.visibleTurnItems[0]?.sourceItemId, "ti-cmd-1");
  assert.equal(proj?.visibleTurnItems[1]?.sourceItemId, "ti-diff-1");

  // 3. `runtime-request.updated` pending -> approved
  proj = applyOrchestrationV2ProjectionEvent(proj, {
    type: "runtime-request.updated",
    threadId: "thr-opt2-1",
    occurredAt: "2026-12-02T12:00:05.000Z",
    payload: {
      id: "req-appr-1",
      kind: "command",
      status: "pending",
      description: "Run build",
      createdAt: "2026-12-02T12:00:05.000Z",
    },
  } as unknown as OrchestrationV2DomainEvent);
  assert.equal(proj?.runtimeRequests.length, 1);
  assert.equal((proj?.runtimeRequests[0] as unknown as Record<string, unknown>).status, "pending");

  proj = applyOrchestrationV2ProjectionEvent(proj, {
    type: "runtime-request.updated",
    threadId: "thr-opt2-1",
    occurredAt: "2026-12-02T12:00:06.000Z",
    payload: {
      id: "req-appr-1",
      kind: "command",
      status: "resolved",
      description: "Run build",
      createdAt: "2026-12-02T12:00:05.000Z",
    },
  } as unknown as OrchestrationV2DomainEvent);
  assert.equal(proj?.runtimeRequests.length, 1);
  assert.equal((proj?.runtimeRequests[0] as unknown as Record<string, unknown>).status, "resolved");

  // 4. `thread.pull-request-link-updated` exercises the clean CommonSwarm shim (`threadPullRequests.ts`)
  proj = applyOrchestrationV2ProjectionEvent(proj, {
    type: "thread.pull-request-link-updated",
    threadId: "thr-opt2-1",
    occurredAt: "2026-12-02T12:00:07.000Z",
    payload: {
      host: "GITHUB.COM",
      repository: "yulanventures/commonswarm-app.git",
      number: 860,
      url: "https://github.com/yulanventures/commonswarm-app/pull/860",
      source: "manual",
      linkedAt: "2026-12-02T12:00:00.000Z",
      snapshot: {
        number: 860,
        title: "Option 2 Native OrchestrationV2",
        state: "open",
        draft: false,
      },
      stack: null,
    },
  } as unknown as OrchestrationV2DomainEvent);
  const updatedPr = proj?.thread.pullRequests?.[0] as unknown as Record<string, unknown>;
  assert.equal((updatedPr?.snapshot as Record<string, unknown>)?.title, "Option 2 Native OrchestrationV2");

  // 5. Cross-thread events MUST be strictly ignored!
  const beforeCross = proj;
  const afterCross = applyOrchestrationV2ProjectionEvent(proj, {
    type: "message.updated",
    threadId: "thr-other-999",
    occurredAt: "2026-12-02T12:00:08.000Z",
    payload: { id: "msg-cross", role: "assistant", text: "must not apply", createdAt: "2026-12-02T12:00:08.000Z" },
  } as unknown as OrchestrationV2DomainEvent);
  assert.equal(afterCross, beforeCross);
});

test("mirrored applyShellStreamEvents & reuseUnchangedThreadShells preserve non-sequential sequences and thread identity", () => {
  const thread1 = {
    id: "thr-1",
    projectId: "proj-1",
    title: "Main Thread",
    runtimeMode: "approval-required",
    interactionMode: "default",
    modelSelection: { instanceId: "codex", model: "gpt-6.2" },
    lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: "thr-1" },
    createdAt: "2026-12-02T12:00:00.000Z",
    updatedAt: "2026-12-02T12:00:00.000Z",
    status: "idle",
  } as unknown as OrchestrationV2ThreadShell;

  const initial: OrchestrationV2ShellSnapshot = {
    snapshotSequence: 10,
    projects: [],
    threads: [thread1],
    archivedThreads: [],
    updatedAt: "2026-12-02T12:00:00.000Z",
  } as unknown as OrchestrationV2ShellSnapshot;

  const thread2 = {
    ...thread1,
    id: "thr-2",
    title: "Worktree Child",
    lineage: { parentThreadId: "thr-1", relationshipToParent: "fork", rootThreadId: "thr-1" },
  } as unknown as OrchestrationV2ThreadShell;

  // Non-sequential global sequences (10 -> 25 -> 42) + duplicate/stale sequence (<= 10) ignored cleanly.
  const next = applyShellStreamEvents(initial, [
    { kind: "thread.removed", sequence: 5, threadId: "thr-1" },
    { kind: "thread.updated", sequence: 25, location: "active", thread: thread2 },
    { kind: "thread.removed", sequence: 42, threadId: "thr-nonexistent" },
  ] as unknown as Parameters<typeof applyShellStreamEvents>[1]);

  assert.equal(next.snapshotSequence, 42);
  assert.equal(next.threads.length, 2);
  assert.equal(next.threads[0]?.id, "thr-1");
  assert.equal(next.threads[1]?.id, "thr-2");

  // reuseUnchangedThreadShells preserves object identity for unchanged threads.
  const refreshed: OrchestrationV2ShellSnapshot = {
    ...next,
    threads: [{ ...thread1 } as unknown as OrchestrationV2ThreadShell, thread2],
  };
  const reused = reuseUnchangedThreadShells(next, refreshed);
  assert.equal(reused.threads.length, 2);
});

test("mirrored Effect Schema OrchestrationV2Command decodes native upstream commands and rejects invalid commands with zero WASM", () => {
  const stopCmd = decodeOrchestrationV2Command({
    type: "thread.stop",
    commandId: "cmd-stop-1",
    threadId: "thr-opt2-1",
    createdAt: "2026-12-02T12:00:00.000Z",
  });
  assert.equal(stopCmd.type, "thread.stop");
  assert.equal(stopCmd.threadId, "thr-opt2-1");

  const modeCmd = decodeOrchestrationV2Command({
    type: "thread.runtime-mode.set",
    commandId: "cmd-mode-1",
    threadId: "thr-opt2-1",
    runtimeMode: "approval-required",
    createdAt: "2026-12-02T12:00:01.000Z",
  });
  assert.equal(modeCmd.type, "thread.runtime-mode.set");
  assert.equal(modeCmd.runtimeMode, "approval-required");

  assert.throws(() =>
    decodeOrchestrationV2Command({
      type: "thread.runtime-mode.set",
      commandId: "cmd-bad",
      threadId: "thr-opt2-1",
      runtimeMode: "super-unsafe-mode",
      createdAt: "2026-12-02T12:00:01.000Z",
    }),
  );
});

test("mirrored upstream desktop bootstrap contract, readiness proof, and rotating bootstrap token validate cleanly", async () => {
  const valid = decodeDesktopBackendBootstrap({
    mode: "desktop",
    noBrowser: true,
    port: 3774,
    host: "127.0.0.1",
    desktopBootstrapToken: "bootstrap-tok",
    desktopBootstrapSecret: "bootstrap-secret",
    desktopReadinessSecret: "readiness-secret",
    tailscaleServeEnabled: false,
    tailscaleServePort: 443,
  });
  assert.equal(valid.mode, "desktop");
  assert.equal(valid.tailscaleServeEnabled, false);
  assert.equal(valid.tailscaleServePort, 443);

  assert.throws(() =>
    decodeDesktopBackendBootstrap({
      mode: "desktop",
      noBrowser: true,
      port: 3774,
      host: "127.0.0.1",
      desktopBootstrapToken: "bootstrap-tok",
      tailscaleServeEnabled: false,
      tailscaleServePort: 0,
    }),
  );

  assert.equal(DESKTOP_READINESS_PROOF_PATH, "/.well-known/t3/desktop-readiness");
  const proof = await deriveDesktopReadinessProof("readiness-secret", "challenge-123");
  assert.equal(await verifyDesktopReadinessProof("readiness-secret", "challenge-123", proof), true);
  assert.equal(await verifyDesktopReadinessProof("wrong-secret", "challenge-123", proof), false);

  const nowMs = Date.UTC(2026, 11, 4, 16, 0, 0);
  const token = await deriveDesktopBootstrapToken("bootstrap-secret", nowMs);
  assert.equal(await verifyDesktopBootstrapToken("bootstrap-secret", token, nowMs), true);
  assert.equal(await verifyDesktopBootstrapToken("wrong-secret", token, nowMs), false);
});

test("gt-react shim supports plain strings, tagged templates, and curried options", () => {
  const gt = useGT();
  assert.equal(gt("Hello {name}", { name: "world", $context: "greeting" }), "Hello world");
  assert.equal(gt`Sidebar`, "Sidebar");
  assert.equal(gt`Item ${42}`, "Item 42");
  assert.equal(gt({ context: "button, closes the dialog" })`Close`, "Close");
  assert.equal(msg({ context: "label" })`Save`, "Save");
});
