import { useSyncExternalStore } from "react";
import type {
  AgentThreadStore,
  AgentThreadStoreState,
  HostDeviceDescriptor,
  HostDeviceShellStore,
  HostDeviceShellStoreState,
} from "../../../../packages/session-client/src/index.ts";
import { resolveAgentStatusForWorkspace } from "../agent-dm/model.ts";
import { LaunchHostThreadDialog } from "../agent-dm/LaunchHostThreadDialog.tsx";
import { AgentThreadView } from "../agent-dm/AgentThreadView.tsx";
import { AppShell } from "../shell/AppShell.tsx";
import type { ShellActions } from "../shell/actions.ts";
import { SEED_STATE } from "./seed.ts";

const NOOP_UNSUB = () => {};

const SEED_HOST_DEVICE: HostDeviceDescriptor = {
  deviceId: "dev-mac-1",
  deviceGeneration: 1,
  ownerUserId: "u-maya",
  label: "Studio Mac",
  identityPubEd25519: "pub-ed25519-demo",
  secretBoxPubX25519: "pub-x25519-demo",
  secretBoxPubSig: "sig-demo",
  controlKeyEpoch: 1,
  lastSeenAt: "2026-11-30T17:41:50.000Z",
};

const SEED_THREAD_STATE: AgentThreadStoreState = {
  mode: "live_owner",
  fallbackReason: null,
  binding: {
    bindingId: "bind-builder-1",
    bindingEpoch: 1,
    principalId: "a-builder",
    primaryWorkspaceId: SEED_STATE.activeWorkspaceId ?? "ws-northwind",
    ownerUserId: "u-maya",
    deviceId: "dev-mac-1",
    deviceGeneration: 1,
    inboundPolicy: "owner_only",
    engineProjectId: "proj-billing",
    engineThreadId: "th-billing-batch",
    inboxThreadId: "th-billing-batch",
    wakeThreadMode: "inbox",
  },
  device: SEED_HOST_DEVICE,
  connected: true,
  hostOnline: true,
  lastSeenAt: "2026-11-30T17:41:50.000Z",
  clockSkewMs: 0,
  engineSeq: 42,
  activeRunId: "run-4",
  runState: "working",
  modelSelection: {
    provider: "codex",
    model: "gpt-5.4",
    runtimeMode: "auto-accept-edits",
    interactionMode: "default",
    optionsList: [{ id: "reasoningEffort", value: "high" }],
  },
  items: [
    {
      itemId: "m1",
      role: "owner",
      text: "Batch the invoice backfill into 5,000-row chunks and verify lock time stays under 200ms.",
      createdAt: "2026-11-30T17:32:00.000Z",
    },
    {
      itemId: "m2",
      role: "agent",
      text: "Rewrote `backfill_invoices.sql` to batch 5,000 rows with a 200ms sleep between commits and added a rollback checksum test.\n\nStaging dry run completed in `4m 02s` with `180ms` peak lock duration.",
      createdAt: "2026-11-30T17:38:00.000Z",
    },
  ],
  toolActivities: [
    {
      activityId: "act-1",
      toolKind: "command",
      status: "completed",
      command: "npm test -- tests/billing-backfill.test.ts",
      output: "PASS tests/billing-backfill.test.ts (14/14 assertions, peak lock 180ms)",
      exitCode: 0,
    },
    {
      activityId: "act-2",
      toolKind: "file_change",
      status: "completed",
      summary: "migrations/20261130_backfill_invoices.sql",
      detail: "+24 -6 lines updated with cursor-based 5,000-row chunking",
    },
    {
      activityId: "act-3",
      toolKind: "command",
      status: "running",
      command: "npm run check:edge && git diff --check",
      output: "Checking 7 edge functions and migration checksums…",
    },
  ],
  diffHunks: [
    {
      filePath: "migrations/20261130_backfill_invoices.sql",
      patch: [
        "@@ -12,6 +12,11 @@",
        " BEGIN;",
        "-UPDATE invoices SET total_cents = computed.total",
        "-FROM computed WHERE invoices.id = computed.id;",
        "+UPDATE invoices SET total_cents = computed.total",
        "+FROM computed",
        "+WHERE invoices.id = computed.id",
        "+  AND invoices.id BETWEEN $1 AND $2;",
        "+PERFORM pg_sleep(0.2);",
        " COMMIT;",
      ].join("\n"),
    },
    {
      filePath: "tests/billing-backfill.test.ts",
      patch: [
        "@@ -40,4 +40,8 @@",
        " test('backfill respects 5000-row batch ceiling', async () => {",
        "+  const stats = await runBackfillDryRun({ batchSize: 5000 });",
        "+  assert.ok(stats.maxLockMs < 200);",
        " });",
      ].join("\n"),
    },
  ],
  pendingApprovals: [],
  pendingUserInputs: [],
  pendingSecrets: [],
  queuedTurns: [],
  offlineQueue: [],
  subagents: [
    {
      subagentId: "sub-1",
      childThreadId: "th-sub-lock-audit",
      title: "Lock Graph Verifier",
      role: "SQL Verifier",
      state: "working",
    },
    {
      subagentId: "sub-2",
      title: "Rollback Script Checker",
      role: "Test Runner",
      state: "ready",
    },
  ],
  linkedPrs: [
    {
      host: "github.com",
      repository: "northwind/billing",
      number: 412,
      url: "https://github.com/northwind/billing/pull/412",
      state: "open",
      title: "Batch invoice backfill in 5,000-row chunks",
      checksState: "passing",
      watching: true,
      watchUntil: "checks",
      failedChecks: [],
    },
  ],
  hasMoreOnHost: false,
  lastError: null,
  activeThreadId: "th-billing-batch",
  nativeProjection: {
    thread: {
      id: "th-billing-batch",
      projectId: "proj-billing",
      title: "Batch invoice backfill",
      branch: "feat/billing-batch-5000",
      worktreePath: "/opt/commonswarm/worktrees/billing-batch",
      runtimeMode: "auto-accept-edits",
      interactionMode: "default",
      createdAt: "2026-11-30T17:20:00.000Z",
      updatedAt: "2026-11-30T17:41:50.000Z",
      issues: [
        {
          key: "BILL-108",
          title: "Prevent table lock during invoice backfill",
          state: "In Progress",
          url: "https://github.com/northwind/billing/issues/108",
        },
      ],
    },
    runs: [
      { id: "run-1", ordinal: 1, status: "completed" },
      { id: "run-2", ordinal: 2, status: "completed" },
      { id: "run-3", ordinal: 3, status: "completed" },
      { id: "run-4", ordinal: 4, status: "running" },
    ],
    plans: [
      {
        kind: "todo_list",
        explanation: "Roll out batched backfill safely with staging verification.",
        steps: [
          { step: "Split UPDATE into 5,000-row ID cursor ranges", status: "completed" },
          { step: "Run staging dry run & verify < 200ms peak lock", status: "completed" },
          { step: "Verify edge checks and link PR #412", status: "in_progress" },
          { step: "Wait for owner approval to schedule 22:10 window", status: "pending" },
        ],
      },
    ],
    checkpoints: [
      {
        id: "cp-3",
        appRunOrdinal: 3,
        status: "ready",
        capturedAt: "2026-11-30T17:38:00.000Z",
        files: [
          { path: "migrations/20261130_backfill_invoices.sql", kind: "modified", additions: 5, deletions: 2 },
          { path: "tests/billing-backfill.test.ts", kind: "modified", additions: 2, deletions: 0 },
        ],
        filesTotal: { count: 2, additions: 7, deletions: 2 },
      },
    ],
  } as unknown as AgentThreadStoreState["nativeProjection"],
};

const SEED_HOST_SHELL_STATE = {
  device: SEED_HOST_DEVICE,
  mode: "live_owner",
  connected: true,
  hostOnline: true,
  lastSeenAt: "2026-11-30T17:41:50.000Z",
  clockSkewMs: 0,
  shellSequence: 9,
  shellSnapshot: null,
  projects: [
    {
      projectId: "proj-billing",
      title: "northwind/billing",
      workspaceRoot: "/opt/commonswarm/repos/billing",
      defaultBranch: "main",
    },
  ],
  threads: [
    {
      threadId: "th-billing-batch",
      projectId: "proj-billing",
      title: "Batch invoice backfill",
      kind: "worktree",
      runState: "working",
      activeRunId: "run-4",
      branch: "feat/billing-batch-5000",
      worktreePath: "/opt/commonswarm/worktrees/billing-batch",
      parentThreadId: null,
      rootThreadId: "th-billing-batch",
      hasPendingRequest: false,
      pinned: true,
      settled: false,
      updatedAt: "2026-11-30T17:41:50.000Z",
      createdAt: "2026-11-30T17:20:00.000Z",
      isInbox: true,
      boundBindingId: "bind-builder-1",
      boundPrincipalId: "a-builder",
      modelSelection: SEED_THREAD_STATE.modelSelection,
    },
  ],
  schedules: [
    {
      id: "sched-nightly",
      title: "Nightly billing checksum audit",
      prompt: "Verify invoice checksum parity",
      enabled: true,
      schedule: { type: "fixed_time", cadence: "daily", hour: 6, minute: 0 },
      projectId: "proj-billing",
      threadId: "th-billing-batch",
      threadMode: "continue",
      workspaceStrategy: { type: "root" },
      modelSelection: SEED_THREAD_STATE.modelSelection,
      runtimeMode: "auto",
      interactionMode: "default",
      createdAt: "2026-11-28T10:00:00.000Z",
      updatedAt: "2026-11-30T06:00:00.000Z",
      nextRunAt: "2026-12-01T06:00:00.000Z",
      lastRunAt: "2026-11-30T06:00:00.000Z",
      lastRunStatus: "succeeded",
      lastRunError: null,
      runCount: 12,
      blockedByPolicy: null,
      isReadOnlyWebhook: false,
    },
  ],
  schedulesLoaded: true,
  schedulesTimeZone: "UTC",
  activeThreadId: null,
  activeThreadSeq: 0,
  activeThreadProjection: null,
  activeRunId: null,
  runState: "working",
  modelSelection: SEED_THREAD_STATE.modelSelection,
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
} as unknown as HostDeviceShellStoreState;

const STUB_STORE = {
  subscribe: () => NOOP_UNSUB,
  getSnapshot: () => SEED_THREAD_STATE,
  sendTurn: async () => ({ commandId: "cmd-1", queued: false }),
  steerTurn: async () => ({ commandId: "cmd-2", ok: true }),
  interruptTurn: async () => ({ commandId: "cmd-3", ok: true }),
  cancelQueuedTurn: async () => ({ commandId: "cmd-4", ok: true }),
  editQueuedTurn: async () => ({ commandId: "cmd-5", ok: true }),
  promoteQueuedTurnToSteer: async () => ({ commandId: "cmd-6", ok: true }),
  switchProvider: async () => ({ commandId: "cmd-7", ok: true }),
  uploadImage: async () => ({ uploadId: "u-1", mime: "image/png" as const, bytes: 1 }),
  cancelSubagent: async () => ({ commandId: "cmd-8", ok: true }),
  setPullRequestWatch: async () => ({ commandId: "cmd-9", ok: true }),
  respondApproval: async () => ({ commandId: "cmd-10", ok: true }),
  respondUserInput: async () => ({ commandId: "cmd-11", ok: true }),
  respondSecretRequest: async () => ({ commandId: "cmd-12", ok: true }),
  renameThread: async () => ({ commandId: "cmd-13", ok: true }),
  pinThread: async () => ({ commandId: "cmd-14", ok: true }),
  settleThread: async () => ({ commandId: "cmd-15", ok: true }),
  archiveThread: async () => ({ commandId: "cmd-16", ok: true }),
  loadFullHistory: async () => false,
  fetchTurnItemBody: async () => null,
} as unknown as AgentThreadStore;

const STUB_HOST_SHELL = {
  subscribe: () => NOOP_UNSUB,
  getSnapshot: () => SEED_HOST_SHELL_STATE,
  getSelectionGeneration: () => 1,
  getRelayClient: () => ({ getState: () => "connected" }),
  connect: async () => SEED_HOST_SHELL_STATE,
  selectThread: async () => undefined,
  forkThread: async () => ({ threadId: "th-fork" }),
  toAgentThreadStateView: () => SEED_THREAD_STATE,
} as unknown as HostDeviceShellStore;

export const CAPTURE_ACTIONS: ShellActions = {
  selectWorkspace: () => undefined,
  selectSection: () => undefined,
  selectFeed: () => undefined,
  switchAccount: () => undefined,
  signOut: () => undefined,
  openPalette: () => undefined,
  createChannel: async () => undefined,
};

export function AgentThreadLiveCapture({ showLaunch = false }: { showLaunch?: boolean }) {
  const live = (window as Window & { threadCaptureStore?: AgentThreadStore }).threadCaptureStore;
  const snapshot = useSyncExternalStore((live ?? STUB_STORE).subscribe, (live ?? STUB_STORE).getSnapshot);
  const builderAgent = SEED_STATE.roster.find((a) => a.principalId === "a-builder") ?? SEED_STATE.roster[0]!;
  return (
    <AppShell
      state={{
        ...SEED_STATE,
        section: "channels",
        activeFeed: { kind: "conversation", conversationId: "dm-builder" },
      }}
      actions={CAPTURE_ACTIONS}
      invitationCount={1}
      agentStatusFor={(principalId) => resolveAgentStatusForWorkspace({
        workspaceId: SEED_STATE.activeWorkspaceId, principalId, liveOverview: null, beaconStore: null,
        ownerRunState: principalId === builderAgent.principalId ? snapshot.runState : undefined,
        nowMs: Date.now(),
      })}
      directAgent={{ principalId: builderAgent.principalId, name: builderAgent.name }}
    >
      {showLaunch && (
        <LaunchHostThreadDialog open onOpenChange={() => {}} onLaunched={() => {}}
          hostShellStore={STUB_HOST_SHELL} hostShellState={SEED_HOST_SHELL_STATE} device={SEED_HOST_DEVICE}
          workspaceName={SEED_STATE.workspaces.find((w) => w.workspaceId === SEED_STATE.activeWorkspaceId)?.name}
          channels={SEED_STATE.channels} onPickProject={async () => null} defaultBindAsAgent onLaunchAndBindAgent={async () => {}}
        />
      )}
      <AgentThreadView
        store={live ?? STUB_STORE}
        hostShellStore={live ? null : STUB_HOST_SHELL}
        agent={builderAgent}
        device={live?.getSnapshot().device ?? SEED_HOST_DEVICE}
        hostSasFingerprint="aa:bb:cc:dd:ee:ff:00:11"
        hasLocalControlKey
        brainTopics={SEED_STATE.brainTopics}
        onOpenBrainTopic={() => undefined}
        asyncFallback={<div />}
      />
    </AppShell>
  );
}
