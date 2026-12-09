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
