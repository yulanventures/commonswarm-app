import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import type {
  AgentThreadStoreState,
  HostProjectSummary,
  HostScheduledTask,
  HostThreadSummary,
} from "../packages/session-client/src/index.ts";
import {
  AGENT_DM_INSPECTOR_TAB_STORAGE_KEY,
  extractAgentThreadDetails,
  filterWorkLogItems,
  parseAgentInspectorTab,
  projectToolActivitiesToWorkLog,
  readAgentInspectorTab,
  summarizeDiffHunks,
  writeAgentInspectorTab,
} from "../apps/web/src/agent-dm/model.ts";

const SHELL_ROOT = resolve(import.meta.dirname, "..");

function makeBaseState(overrides: Partial<AgentThreadStoreState> = {}): AgentThreadStoreState {
  return {
    mode: "live_owner",
    fallbackReason: null,
    binding: {
      bindingId: "bind-1",
      bindingEpoch: 1,
      principalId: "a-builder",
      primaryWorkspaceId: "ws-1",
      ownerUserId: "u-owner",
      deviceId: "dev-1",
      deviceGeneration: 1,
      inboundPolicy: "owner_only",
      engineProjectId: "proj-1",
      engineThreadId: "th-1",
      inboxThreadId: "th-1",
      wakeThreadMode: "inbox",
    },
    device: null,
    connected: true,
    hostOnline: true,
    lastSeenAt: "2026-12-03T18:00:00.000Z",
    clockSkewMs: 0,
    engineSeq: 12,
    activeRunId: "run-2",
    runState: "working",
    modelSelection: {
      provider: "codex",
      model: "gpt-5.4",
      runtimeMode: "auto-accept-edits",
      interactionMode: "plan",
      optionsList: [{ id: "reasoningEffort", value: "high" }],
    },
    items: [],
    toolActivities: [],
    diffHunks: [],
    pendingApprovals: [],
    pendingUserInputs: [],
    pendingSecrets: [],
    queuedTurns: [],
    offlineQueue: [],
    subagents: [],
    linkedPrs: [],
    hasMoreOnHost: false,
    lastError: null,
    activeThreadId: "th-1",
    nativeProjection: null,
    ...overrides,
  };
}

test("agent inspector tab storage validates strict allowlist and tolerates blocked storage", () => {
  assert.equal(parseAgentInspectorTab("details"), "details");
  assert.equal(parseAgentInspectorTab("diffs"), "diffs");
  assert.equal(parseAgentInspectorTab("activity"), "activity");
  assert.equal(parseAgentInspectorTab("prs"), "prs");
  assert.equal(parseAgentInspectorTab("agents"), "agents");
  assert.equal(parseAgentInspectorTab("javascript:alert(1)"), null);
  assert.equal(parseAgentInspectorTab("unknown"), null);
  assert.equal(parseAgentInspectorTab(null), null);

  const mem = new Map<string, string>();
  const mockStorage = {
    getItem: (k: string) => mem.get(k) ?? null,
    setItem: (k: string, v: string) => {
      mem.set(k, v);
    },
  };
  assert.equal(readAgentInspectorTab(mockStorage), "details");
  writeAgentInspectorTab("activity", mockStorage);
  assert.equal(mem.get(AGENT_DM_INSPECTOR_TAB_STORAGE_KEY), "activity");
  assert.equal(readAgentInspectorTab(mockStorage), "activity");

  mem.set(AGENT_DM_INSPECTOR_TAB_STORAGE_KEY, "evil");
  assert.equal(readAgentInspectorTab(mockStorage), "details");

  const throwingStorage = {
    getItem: () => {
      throw new Error("SecurityError");
    },
    setItem: () => {
      throw new Error("SecurityError");
    },
  };
  assert.equal(readAgentInspectorTab(throwingStorage), "details");
  assert.doesNotThrow(() => writeAgentInspectorTab("diffs", throwingStorage));
});

test("extractAgentThreadDetails projects project, branch/worktree, plan, checkpoints, safe issues, runs, and schedules with bidi stripping", () => {
  const projects: HostProjectSummary[] = [
    {
      projectId: "proj-1",
      title: "northwind/billing",
      workspaceRoot: "/opt/commonswarm/repos/billing",
      defaultBranch: "main",
    },
  ];
  const activeThread: HostThreadSummary = {
    threadId: "th-1",
    projectId: "proj-1",
    title: "Fallback title",
    kind: "worktree",
    runState: "working",
    activeRunId: "run-2",
    branch: "feat/fallback",
    worktreePath: "/opt/commonswarm/worktrees/billing-1",
    parentThreadId: null,
    rootThreadId: "th-1",
    hasPendingRequest: false,
    pinned: true,
    settled: false,
    updatedAt: "2026-12-03T18:01:00.000Z",
    createdAt: "2026-12-03T17:50:00.000Z",
    isInbox: false,
    boundBindingId: "bind-1",
    boundPrincipalId: "a-builder",
    modelSelection: null,
  };
  const schedules: HostScheduledTask[] = [
    {
      id: "sched-match",
      title: "Nightly audit",
      prompt: "Check billing",
      enabled: true,
      schedule: { type: "interval", everyMs: 3_600_000 },
      projectId: "proj-1",
      threadId: "th-1",
      threadMode: "continue",
      workspaceStrategy: { type: "root" },
      modelSelection: null,
      runtimeMode: "auto",
      interactionMode: "default",
      createdAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-03T00:00:00.000Z",
      nextRunAt: null,
      lastRunAt: null,
      lastRunStatus: "succeeded",
      lastRunError: null,
      runCount: 4,
      blockedByPolicy: null,
      isReadOnlyWebhook: false,
    },
    {
      id: "sched-other",
      title: "Other repo job",
      prompt: "Unrelated",
      enabled: true,
      schedule: { type: "interval", everyMs: 3_600_000 },
      projectId: "proj-other",
      threadId: "th-other",
      threadMode: "new_thread",
      workspaceStrategy: { type: "root" },
      modelSelection: null,
      runtimeMode: "auto",
      interactionMode: "default",
      createdAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-03T00:00:00.000Z",
      nextRunAt: null,
      lastRunAt: null,
      lastRunStatus: "never",
      lastRunError: null,
      runCount: 0,
      blockedByPolicy: null,
      isReadOnlyWebhook: false,
    },
  ];

  const state = makeBaseState({
    nativeProjection: {
      thread: {
        id: "th-1",
        projectId: "proj-1",
        title: "Batch\u202E backfill",
        branch: "feat/billing\u202E-batch",
        worktreePath: "/opt/commonswarm/worktrees/billing-1",
        runtimeMode: "auto-accept-edits",
        interactionMode: "plan",
        createdAt: "2026-12-03T17:50:00.000Z",
        updatedAt: "2026-12-03T18:05:00.000Z",
        issues: [
          { key: "BILL-1", title: "Safe issue", state: "open", url: "https://github.com/northwind/billing/issues/1" },
          { key: "BILL-2", title: "Evil JS", state: "open", url: "javascript:alert(1)" },
          { key: "BILL-3", title: "Creds URL", state: "open", url: "https://user:pass@github.com/northwind/billing/issues/3" },
          { key: "BILL-4", title: "Plain HTTP", state: "open", url: "http://github.com/northwind/billing/issues/4" },
        ],
      },
      runs: [
        { id: "run-1", ordinal: 1, status: "completed" },
        { id: "run-2", ordinal: 2, status: "running" },
      ],
      plans: [
        { kind: "proposed_plan", markdown: "Old plan" },
        {
          kind: "todo_list",
          explanation: "Safe rollout",
          steps: [
            { step: "Step \u202Eone", status: "completed" },
            { step: "Step two", status: "in_progress" },
            { step: "Step three", status: "pending" },
          ],
        },
      ],
      checkpoints: [
        {
          id: "cp-1",
          appRunOrdinal: 1,
          status: "ready",
          capturedAt: "2026-12-03T17:55:00.000Z",
          files: [{ path: "a.sql", kind: "modified", additions: 3, deletions: 1 }],
        },
        {
          id: "cp-2",
          appRunOrdinal: 2,
          status: "ready",
          capturedAt: "2026-12-03T18:02:00.000Z",
          files: [{ path: "b.ts", kind: "added", additions: 10, deletions: 0 }],
          filesTotal: { count: 2, additions: 12, deletions: 1 },
        },
      ],
    } as unknown as AgentThreadStoreState["nativeProjection"],
  });

  const details = extractAgentThreadDetails({
    state,
    agentName: "Builder",
    hostLabel: "Studio Mac",
    activeThread,
    projects,
    schedules,
  });

  assert.equal(details.title, "Batch backfill");
  assert.equal(details.branch, "feat/billing-batch");
  assert.equal(details.projectTitle, "northwind/billing");
  assert.equal(details.isWorktree, true);
  assert.equal(details.provider, "codex");
  assert.equal(details.model, "gpt-5.4");
  assert.equal(details.runtimeMode, "auto-accept-edits");
  assert.equal(details.interactionMode, "plan");
  assert.equal(details.reasoningEffort, "high");
  assert.equal(details.pinned, true);
  assert.equal(details.settled, false);
  assert.equal(details.runSummary.totalRuns, 2);
  assert.equal(details.runSummary.completedRuns, 1);
  assert.equal(details.runSummary.activeRunOrdinal, 2);

  assert.ok(details.plan && details.plan.kind === "todo_list");
  assert.equal(details.plan.completedCount, 1);
  assert.equal(details.plan.totalCount, 3);
  assert.equal(details.plan.steps[0]!.step, "Step one");

  assert.deepEqual(details.checkpoints.map((c) => c.id), ["cp-2", "cp-1"]);
  assert.equal(details.checkpoints[0]!.fileCount, 2);
  assert.equal(details.checkpoints[0]!.additions, 12);

  assert.equal(details.linkedIssues.length, 4);
  assert.equal(details.linkedIssues[0]!.safeUrl, "https://github.com/northwind/billing/issues/1");
  assert.equal(details.linkedIssues[1]!.safeUrl, null);
  assert.equal(details.linkedIssues[2]!.safeUrl, null);
  assert.equal(details.linkedIssues[3]!.safeUrl, null);

  assert.deepEqual(details.schedules.map((s) => s.id), ["sched-match"]);
});

test("summarizeDiffHunks and filterWorkLogItems categorize accurately", () => {
  const stats = summarizeDiffHunks([
    { filePath: "a.ts", patch: "@@ -1,2 +1,3 @@\n-old\n+new1\n+new2\n keep" },
    { filePath: "b.ts", patch: "@@ -1,2 +1,1 @@\n-gone\n keep" },
  ]);
  assert.equal(stats.fileCount, 2);
  assert.equal(stats.totalAdditions, 2);
  assert.equal(stats.totalDeletions, 2);

  const workLog = projectToolActivitiesToWorkLog([
    { activityId: "1", toolKind: "command", status: "completed", command: "npm test", exitCode: 0 },
    { activityId: "2", toolKind: "file_change", status: "completed", summary: "a.ts" },
    { activityId: "3", toolKind: "web_search", status: "completed", summary: "docs" },
  ]);
  assert.equal(filterWorkLogItems(workLog, "all").length, 3);
  assert.deepEqual(filterWorkLogItems(workLog, "commands").map((i) => i.activityId), ["1"]);
  assert.deepEqual(filterWorkLogItems(workLog, "edits").map((i) => i.activityId), ["2"]);
  assert.deepEqual(filterWorkLogItems(workLog, "tools").map((i) => i.activityId), ["3"]);
});

test("InspectorPane, AgentThreadView, and agent-dm.css wire full 5-tab right panel with zero literal colors", () => {
  const inspectorSrc = readFileSync(resolve(SHELL_ROOT, "apps/web/src/agent-dm/InspectorPane.tsx"), "utf8");
  const threadViewSrc = readFileSync(resolve(SHELL_ROOT, "apps/web/src/agent-dm/AgentThreadView.tsx"), "utf8");
  const css = readFileSync(resolve(SHELL_ROOT, "apps/web/src/styles/agent-dm.css"), "utf8");

  for (const tab of ["details", "diffs", "activity", "prs", "agents"]) {
    assert.match(inspectorSrc, new RegExp(`data-inspector-tab="${tab}"`));
    assert.match(inspectorSrc, new RegExp(`data-inspector-panel="${tab}"`));
  }
  assert.match(inspectorSrc, /data-slot="agent-details-card"/);
  assert.match(inspectorSrc, /data-slot="agent-plan-progress"/);
  assert.match(inspectorSrc, /data-slot="agent-checkpoint-list"/);
  assert.match(threadViewSrc, /extractAgentThreadDetails\(/);
  assert.match(threadViewSrc, /data-agent-header-branch=""/);
  assert.match(threadViewSrc, /data-agent-header-model=""/);
  assert.doesNotMatch(inspectorSrc, /onRunScheduleNow|data-run-schedule/);
  assert.doesNotMatch(threadViewSrc, /runScheduleNow/);

  assert.deepEqual(css.match(/#[0-9a-fA-F]{3,8}\b|rgba?\(/g) ?? [], []);
});
