/**
 * Clickable "Working" / "Waiting" Status Pill & Hermes/OpenClaw ACP Onboarding Web Verification Suite:
 * 1. `resolveAgentLiveStatusTarget`: owner live subthread priority (pending request > working > unsettled > inbox > DM),
 *    settled thread deprioritization, teammate DM fallback, and teammate non-DM null isolation.
 * 2. `buildAcpOnboardingCommands`, `deriveAcpProviderSlug`, `shellSingleQuote`, `validateOptionalAnchorPath`:
 *    shell-injection defense, traversal refusal, UUID fencing, and enforced safe defaults.
 * 3. UI & a11y contracts across `AgentStatusInline`, `MessageRow`, `WaitingView`, `AgentsView`,
 *    `NavColumn` (zero nested buttons), `AddAgentDialog`, `AcpAgentOnboardingView`, and `App.tsx`.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { resolveAgentLiveStatusTarget } from "../apps/web/src/agent-dm/model.ts";
import {
  LOCAL_ACP_AGENT_CATALOG,
  buildAcpOnboardingCommands,
  deriveAcpProviderSlug,
  shellSingleQuote,
  validateOptionalAnchorPath,
} from "../apps/web/src/agents/acp-onboarding.ts";
import type { AgentSeatRecord, ConversationRecord } from "../packages/contracts/src/index.ts";
import type {
  AgentThreadBindingDescriptor,
  HostThreadSummary,
} from "../packages/session-client/src/index.ts";

const OWNER_ID = "10000000-0000-4000-8000-000000000011";
const TEAMMATE_ID = "10000000-0000-4000-8000-000000000022";
const WS_ID = "20000000-0000-4000-8000-000000000011";
const DEVICE_ID = "30000000-0000-4000-8000-000000000011";
const BINDING_ID = "40000000-0000-4000-8000-000000000011";
const PRINCIPAL_ID = "50000000-0000-4000-8000-000000000011";

function makeThread(overrides: Partial<HostThreadSummary> = {}): HostThreadSummary {
  return {
    threadId: "thr-inbox",
    projectId: "proj-cs",
    title: "Inbox",
    kind: "inbox",
    isInbox: true,
    boundBindingId: BINDING_ID,
    boundPrincipalId: PRINCIPAL_ID,
    runState: "ready",
    activeRunId: null,
    branch: null,
    worktreePath: null,
    parentThreadId: null,
    rootThreadId: null,
    modelSelection: null,
    hasPendingRequest: false,
    pendingRuntimeRequest: null,
    pinned: false,
    settled: false,
    createdAt: "2026-12-03T17:00:00.000Z",
    updatedAt: "2026-12-03T18:00:00.000Z",
    ...overrides,
  };
}

test("resolveAgentLiveStatusTarget jumps owners to active working/waiting host thread and keeps teammates strictly isolated", () => {
  const roster: readonly AgentSeatRecord[] = [
    { principalId: PRINCIPAL_ID, name: "CommonSwarm Lead", ownerUserId: OWNER_ID } as AgentSeatRecord,
  ];
  const bindings: readonly AgentThreadBindingDescriptor[] = [
    {
      bindingId: BINDING_ID,
      bindingEpoch: 1,
      principalId: PRINCIPAL_ID,
      primaryWorkspaceId: WS_ID,
      deviceId: DEVICE_ID,
      deviceGeneration: 1,
      ownerUserId: OWNER_ID,
      inboundPolicy: "owner_only",
      engineProjectId: "proj-cs",
      inboxThreadId: "thr-inbox",
      engineThreadId: "thr-inbox",
      wakeThreadMode: "inbox",
      revokedAt: null,
    },
  ];
  const conversations: readonly ConversationRecord[] = [
    {
      conversationId: "conv-dm-1",
      kind: "dm",
      title: "CommonSwarm Lead",
      peerAgentId: PRINCIPAL_ID,
      unreadCount: 0,
    } as ConversationRecord,
  ];

  // 1. Actively working unsettled worktree subthread wins over settled working thread & ready inbox thread.
  const threadsWithWorking = new Map<string, readonly HostThreadSummary[]>([
    [
      DEVICE_ID,
      [
        makeThread({ threadId: "thr-inbox", runState: "ready", updatedAt: "2026-12-03T18:00:00.000Z" }),
        makeThread({
          threadId: "thr-wt-settled",
          kind: "worktree",
          isInbox: false,
          boundBindingId: null,
          boundPrincipalId: null,
          parentThreadId: "thr-inbox",
          rootThreadId: "thr-inbox",
          runState: "working",
          settled: true,
          updatedAt: "2026-12-03T18:09:00.000Z",
        }),
        makeThread({
          threadId: "thr-wt-active",
          kind: "worktree",
          isInbox: false,
          boundBindingId: null,
          boundPrincipalId: null,
          parentThreadId: "thr-inbox",
          rootThreadId: "thr-inbox",
          runState: "working",
          settled: false,
          updatedAt: "2026-12-03T18:05:00.000Z",
        }),
      ],
    ],
  ]);
  assert.deepEqual(
    resolveAgentLiveStatusTarget({
      principalId: PRINCIPAL_ID,
      viewerUserId: OWNER_ID,
      workspaceId: WS_ID,
      roster,
      conversations,
      bindings,
      hostThreadsByDevice: threadsWithWorking,
    }),
    { kind: "host_thread", deviceId: DEVICE_ID, threadId: "thr-wt-active" },
  );

  // 2. Pending owner request thread takes highest priority over a merely working thread.
  const threadsWithWaiting = new Map<string, readonly HostThreadSummary[]>([
    [
      DEVICE_ID,
      [
        makeThread({ threadId: "thr-wt-active", kind: "worktree", isInbox: false, runState: "working" }),
        makeThread({
          threadId: "thr-sched-waiting",
          kind: "scheduled",
          isInbox: false,
          boundBindingId: null,
          boundPrincipalId: null,
          parentThreadId: "thr-inbox",
          rootThreadId: "thr-inbox",
          runState: "ready",
          hasPendingRequest: true,
          updatedAt: "2026-12-03T18:04:00.000Z",
        }),
      ],
    ],
  ]);
  assert.deepEqual(
    resolveAgentLiveStatusTarget({
      principalId: PRINCIPAL_ID,
      viewerUserId: OWNER_ID,
      workspaceId: WS_ID,
      roster,
      conversations,
      bindings,
      hostThreadsByDevice: threadsWithWaiting,
    }),
    { kind: "host_thread", deviceId: DEVICE_ID, threadId: "thr-sched-waiting" },
  );

  // 3. Owner with no cached active subthread falls back cleanly to Agent DM.
  assert.deepEqual(
    resolveAgentLiveStatusTarget({
      principalId: PRINCIPAL_ID,
      viewerUserId: OWNER_ID,
      workspaceId: WS_ID,
      roster,
      conversations,
      bindings,
      hostThreadsByDevice: new Map(),
    }),
    { kind: "agent_dm", principalId: PRINCIPAL_ID },
  );

  // 4. Teammate with existing DM gets async conversation target (NEVER host_thread!).
  assert.deepEqual(
    resolveAgentLiveStatusTarget({
      principalId: PRINCIPAL_ID,
      viewerUserId: TEAMMATE_ID,
      workspaceId: WS_ID,
      roster,
      conversations,
      bindings,
      hostThreadsByDevice: threadsWithWorking,
    }),
    { kind: "conversation", conversationId: "conv-dm-1" },
  );

  // 5. Teammate with NO existing DM gets null (never a dead-end clickable button).
  assert.equal(
    resolveAgentLiveStatusTarget({
      principalId: PRINCIPAL_ID,
      viewerUserId: TEAMMATE_ID,
      workspaceId: WS_ID,
      roster,
      conversations: [],
      bindings,
      hostThreadsByDevice: threadsWithWorking,
    }),
    null,
  );
});

test("Hermes & OpenClaw onboarding command builder quotes shell inputs safely, blocks traversal, and enforces kind-prefixed slugs", () => {
  assert.deepEqual(
    LOCAL_ACP_AGENT_CATALOG.map((s) => ({ kind: s.kind, bin: s.binaryName })),
    [
      { kind: "hermes", bin: "hermes-t3-acp" },
      { kind: "openclaw", bin: "openclaw-t3-acp" },
    ],
  );

  // Default Hermes command includes validated workspace UUID.
  const builtDefault = buildAcpOnboardingCommands({
    kind: "hermes",
    agentName: "Hermes",
    workspaceId: WS_ID,
  });
  assert.equal(builtDefault.providerId, "hermes");
  assert.equal(builtDefault.anchorError, null);
  assert.equal(builtDefault.discoverCommand, "cswarm host discover-acp");
  assert.equal(
    builtDefault.addCommand,
    `cswarm host add-acp-agent --kind hermes --name 'Hermes' --workspace-id '${WS_ID}'`,
  );

  // Custom name derives safe kind-prefixed provider slug and single-quotes shell metacharacters.
  assert.equal(deriveAcpProviderSlug("openclaw", "Cooper Ops"), "openclaw-cooper-ops");
  assert.equal(shellSingleQuote("O'Brien $(whoami)"), "'O'\\''Brien $(whoami)'");
  const builtInjection = buildAcpOnboardingCommands({
    kind: "openclaw",
    agentName: "Cooper's $(rm -rf /)\u0007",
    workspaceId: "not-a-uuid",
    anchorRoot: "/opt/commonswarm/anchors/cooper",
  });
  assert.equal(builtInjection.anchorError, null);
  assert.ok(builtInjection.providerId.startsWith("openclaw-"));
  assert.doesNotMatch(builtInjection.addCommand, /--workspace-id/);
  assert.match(builtInjection.addCommand, /--name 'Cooper'\\''s \$\(rm -rf \/\)'/);
  assert.match(builtInjection.addCommand, /--anchor-root '\/opt\/commonswarm\/anchors\/cooper'/);

  // Path traversal and relative paths are rejected.
  assert.ok(validateOptionalAnchorPath("relative/path").error);
  assert.ok(validateOptionalAnchorPath("/opt/commonswarm/../etc").error);
  assert.ok(validateOptionalAnchorPath("/").error);
  const badAnchor = buildAcpOnboardingCommands({
    kind: "hermes",
    agentName: "Hermes",
    anchorRoot: "/tmp/../escape",
  });
  assert.ok(badAnchor.anchorError);
  assert.doesNotMatch(badAnchor.addCommand, /--anchor-root/);
});

test("UI wiring and a11y contracts for clickable status pills and Hermes/OpenClaw onboarding", () => {
  const shellRoot = resolve(import.meta.dirname, "..");
  const badgeSrc = readFileSync(join(shellRoot, "apps/web/src/kit/badge.tsx"), "utf8");
  const messageRowSrc = readFileSync(join(shellRoot, "apps/web/src/chat/MessageRow.tsx"), "utf8");
  const navColumnSrc = readFileSync(join(shellRoot, "apps/web/src/shell/NavColumn.tsx"), "utf8");
  const agentsViewSrc = readFileSync(join(shellRoot, "apps/web/src/agents/AgentsView.tsx"), "utf8");
  const addDialogSrc = readFileSync(join(shellRoot, "apps/web/src/agents/AddAgentDialog.tsx"), "utf8");
  const acpViewSrc = readFileSync(join(shellRoot, "apps/web/src/agents/AcpAgentOnboardingView.tsx"), "utf8");
  const appSrc = readFileSync(join(shellRoot, "apps/web/src/App.tsx"), "utf8");

  // AgentStatusInline renders a real <button type="button"> when interactive and <span> when not.
  assert.match(badgeSrc, /<button[\s\S]*type="button"[\s\S]*data-slot="agent-status-inline"[\s\S]*data-interactive=""/);
  assert.match(messageRowSrc, /onOpenAgentStatus/);
  assert.match(agentsViewSrc, /data-slot="agent-status"[\s\S]*data-interactive=""/);
  assert.match(agentsViewSrc, /data-host-add-acp=/);

  // NavColumn passes NO onClick to AgentStatusInline inside NavRow (prevents nested buttons!).
  assert.match(navColumnSrc, /<AgentStatusInline status=\{item\.status\} \/>/);
  assert.doesNotMatch(navColumnSrc, /<AgentStatusInline[^>]*\bonClick\b/);

  // Guided ACP onboarding renders Hermes/OpenClaw rows and never executes commands remotely.
  assert.match(addDialogSrc, /LOCAL_ACP_AGENT_CATALOG/);
  assert.match(addDialogSrc, /AcpAgentOnboardingView/);
  assert.match(acpViewSrc, /buildAcpOnboardingCommands/);
  assert.doesNotMatch(acpViewSrc, /child_process|exec\(|spawn\(/);

  // App.tsx wires agentStatusActionFor to AppShell, ChatView, WaitingView, and AgentsView.
  assert.match(appSrc, /resolveAgentLiveStatusTarget/);
  assert.match(appSrc, /agentStatusActionFor=\{agentStatusActionFor\}/);
});
